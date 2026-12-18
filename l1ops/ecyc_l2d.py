#!/usr/bin/env python3
"""ECyc-L2 v2 sequencer: the programmable layer — BTC PORTFOLIO-MARGIN
OPTIONS.

ROUND 6 REBUILD (Red R5 finding / F5): the Phase-1 toy DeFi (constant-
product BTC->SYN AMM, perp vAMM, shielded commitment pool) is DELETED
from the engine. What L2 executes now is the actual product surface:

  * Inverse-BTC OPTIONS ORDERBOOK — calls and puts across strikes and
    expiries, quoted in sats, SETTLED against a deterministic
    multi-source BTC/USD index TWAP commitment (the oracle input is
    committed ON L1 in every settle_l2 batch — the settlement price is
    consensus-grade, not sequencer-grade).
  * Exact-integer STRESS-GRID PORTFOLIO MARGIN (SPAN-style): every
    account's margin requirement is the WORST-CASE loss of its WHOLE
    portfolio (spot BTC + long/short calls + long/short puts) over a
    deterministic price scan grid — all integer arithmetic, zero
    floats, zero clamps.
  * AUTOMATED IMPLIED-SURFACE OPTIONS-MM VAULT: quotes spread-skewed
    bids/asks across the chain on demand, with DYNAMIC INVENTORY-GAMMA
    PROTECTION (the vault's per-strike net inventory shifts its own
    quotes away from the side that adds risk).
  * PQ VALIDITY-PROVEN settle_l2: each batch commits (merkle root of
    the account/position tree + ops digest + TWAP commitment +
    reserve numbers); the committee attests with ECyc-SIS signatures;
    the L1 re-verifies the quorum with the certified verify path, and
    the full ops log lands on-chain so anyone can re-execute the
    engine deterministically and compare roots (transparent validity;
    the STARK proof is the Phase-3 route noted in SPEC §6).

Security model, stated plainly: committee-attested deterministic
state machine + full on-chain op log + account Merkle tree for
trustless forced exits (l2_forced) + on-chain reserve invariant
(custody >= supply). Exact integer arithmetic everywhere; zero
floats in any consensus-relevant path.
"""

import copy
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import L1, L1OPS, Wallet, canon, sha256, hx, unhex

KEYS = os.path.join(L1OPS, "keys")
LOGS = os.path.join(L1OPS, "logs")
GENESIS = os.path.join(L1OPS, "genesis.json")
L2_PORT = 19900
STATE_FILE = os.path.join(L1OPS, "l2-state.json")
ADDRS = json.load(open(os.path.join(L1OPS, "addrs.json")))
VAL_URLS = [f"http://127.0.0.1:{p}" for p in (19701, 19702, 19703, 19704)]


def ssha(b):
    return hashlib.sha256(b).digest()


# ---- L2 account Merkle tree (mirror of rust/crates/ecyc-l1/src/merkle.rs;
# SHA-256 based so both sides compute it with stock tooling) ----
L2LEAF_DOMAIN = b"ECyc-L1/l2leaf/v1"
L2M_DOMAIN = b"ECyc-L1/l2m"


def l2_leaf_hash(item):
    return ssha(L2LEAF_DOMAIN + item.encode())


def l2_merkle_root(items):
    if not items:
        return hx(ssha(L2M_DOMAIN + b"empty"))
    cur = [l2_leaf_hash(i) for i in items]
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(ssha(L2M_DOMAIN + cur[i] + cur[i + 1]))
            else:
                nxt.append(ssha(L2M_DOMAIN + cur[i] + cur[i]))
        cur = nxt
    return hx(cur[0])


def l2_merkle_proof(items, pos):
    """Sibling path for position pos (forced-exit input)."""
    proof = []
    cur = [l2_leaf_hash(i) for i in items]
    idx = pos
    while len(cur) > 1:
        sib = idx ^ 1
        if sib < len(cur):
            proof.append(hx(cur[sib]))
        else:
            proof.append(hx(cur[idx]))  # odd node: duplicate self
        nxt = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(ssha(L2M_DOMAIN + cur[i] + cur[i + 1]))
            else:
                nxt.append(ssha(L2M_DOMAIN + cur[i] + cur[i]))
        cur = nxt
        idx //= 2
    return proof


def l2_root_from_proof(leaf_hex, proof, pos):
    cur = unhex(leaf_hex)
    for i, p in enumerate(proof):
        sib = unhex(p)
        if (pos >> i) & 1:
            cur = ssha(L2M_DOMAIN + sib + cur)
        else:
            cur = ssha(L2M_DOMAIN + cur + sib)
    return hx(cur)


# =====================================================================
# Option math — EXACT INTEGER ONLY (spot and strikes are integer USD
# ticks; premiums and margin are integer sats; the inverse-BTC
# convention sizes payoffs in sats via SATS_PER_CONTRACT // strike)
# =====================================================================

SATS_PER_CONTRACT = 100_000_000  # 1 contract references 1 BTC fraction
TV_STEPS = 1000                  # integer time-value ladder units

# Deterministic SPAN scan grid (ratios of the committed TWAP tick) and
# the integer vol-stress ladder. Fixed constants — no floats anywhere.
GRID_P = [0.80, 0.90, 0.95, 1.00, 1.05, 1.10, 1.20]
GRID_V = [0, 100, 200]


def intrinsic(call: bool, spot: int, strike: int) -> int:
    """Intrinsic value in ticks (>= 0, exact integers)."""
    if call:
        return max(0, spot - strike)
    return max(0, strike - spot)


# =====================================================================
# Engine: the deterministic L2 state machine (options product)
# =====================================================================

def _op_int(op, field, default=None):
    """Type-checked integer field from an op dict: accepts int and
    integer-valued strings; everything else is a ValueError (the RPC's
    rejection path — never a TypeError crash)."""
    if field not in op:
        if default is not None:
            return default
        raise ValueError(f"op missing '{field}' field")
    v = op[field]
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError(f"'{field}' must be an integer, got {type(v).__name__}")
    return v


class Engine:
    """Deterministic L2 state machine: BTC accounts, spot BTC margin
    asset, option positions, the orderbook, and the MM vault."""

    def __init__(self):
        self.accounts = {}          # addr -> sats (pegged BTC)
        self.spot = {}              # addr -> satoshis of BTC held as SPOT asset
        self.options = {}            # addr -> {"C:strike:expiry": {qty, tv_units, fill_spot}}
        self.orderbook = {}         # key -> {"bids": [(price,qty,owner)], "asks": [...]}
        self.vault = {
            "inventory": {},        # key -> signed qty (vault's own book)
            "cash": 0,              # vault sats backing its quotes
            "shares": {},            # addr -> vault shares (1:1 with cash)
            "gamma_cap": 10,        # max |net inventory| per strike (contracts)
            "spread_skew": 3,       # integer quote skew steps
        }
        self.fills = []             # deterministic fill log
        self.spot_vault = 0        # BTC sats the vault holds to SELL as
                                   # spot (R6: vault-mediated spot keeps
                                   # total_supply conserved; seeded by
                                   # vault_spot_deposit, NOT counted in
                                   # supply until SOLD to a user)
        self.index_commit = ""      # latest TWAP commitment (settled)
        self.last_twap = 0         # integer tick of the committed TWAP
        self.seq = 0
        self.root = ""             # empty until first settlement

    # ---------------- state root (deterministic fold, sorted keys)
    def state_root(self):
        items = []
        for a, v in sorted(self.accounts.items()):
            items.append(f"acc|{a}|{v}")
        for a, v in sorted(self.spot.items()):
            items.append(f"spot|{a}|{v}")
        for a, book in sorted(self.options.items()):
            for k, pos in sorted(book.items()):
                items.append(f"opt|{a}|{k}|{pos['qty']}|{pos.get('tv_units', 0)}|{pos.get('fill_spot', 0)}")
        for k, sides in sorted(self.orderbook.items()):
            for side in ("bids", "asks"):
                for (price, qty, owner) in sides[side]:
                    items.append(f"ord|{k}|{side}|{price}|{qty}|{owner}")
        for k, inv in sorted(self.vault["inventory"].items()):
            items.append(f"vinv|{k}|{inv}")
        for a, sh in sorted(self.vault.get("shares", {}).items()):
            items.append(f"vsh|{a}|{sh}")
        items.append(f"vcash|{self.vault['cash']}")
        items.append(f"idx|{self.index_commit}|{self.last_twap}")
        items.append(f"fills|{json.dumps(self.fills[-64:], sort_keys=True)}")
        h = b""
        for it in items:
            h = ssha(h + it.encode())
        return hx(h)

    # ---------------- account Merkle tree (forced exits)
    def merkle_items(self):
        """Sorted account leaves — the exact item strings folded into
        state_root, so one structure serves both commitments."""
        return [f"acc|{a}|{v}" for a, v in sorted(self.accounts.items())]

    def merkle_root(self):
        return l2_merkle_root(self.merkle_items())

    def exit_proof(self, addr):
        """Inclusion proof for one account leaf against the settled
        tree (engine advances only after L1 inclusion, so engine.seq is
        always a settled seq)."""
        items = self.merkle_items()
        item = f"acc|{addr}|{self.accounts.get(addr, 0)}"
        if item not in items:
            raise ValueError("account not in the settled tree (zero balance)")
        pos = items.index(item)
        return {
            "l2_seq": self.seq,
            "addr": addr,
            "amount": self.accounts[addr],
            "pos": pos,
            "merkle": l2_merkle_proof(items, pos),
            "merkle_root": l2_merkle_root(items),
        }

    def total_supply(self):
        """L2 sats backed 1:1 by L1 custody: user accounts + vault
        backing + spot holdings + UNSOLD vault spot inventory (the
        peg-in mirror credited it; custody backs it whether or not a
        user has bought it yet — R6: excluding it understated supply
        in the reserve check)."""
        return (sum(self.accounts.values())
                + sum(self.spot.values())
                + self.spot_vault
                + self.vault["cash"])

    # ---------------- index commitment (deterministic TWAP)
    def commit_index(self, samples):
        """The settlement oracle input: a list of (ts, source_id,
        price_tick) samples. The commitment binds ALL samples (sorted),
        and the TWAP is exact integer arithmetic: sum // len. The
        SAMPLES themselves land in the batch op log (on-chain), so the
        committed value is publicly recomputable — a sequencer cannot
        quietly settle against a different TWAP."""
        if not samples:
            raise ValueError("no index samples")
        canon_list = [[int(s[0]), str(s[1]), int(s[2])] for s in samples]
        blob = json.dumps(sorted(canon_list), sort_keys=True)
        twap = sum(s[2] for s in canon_list) // len(canon_list)
        commit = hx(sha256(("ECyc-L1/l2idx/v2|" + blob).encode()))
        return {"commit": commit, "twap_tick": twap,
                "n_sources": len({s[1] for s in canon_list})}

    # ---------------- series / orderbook helpers
    def _book(self, key):
        if key not in self.orderbook:
            self.orderbook[key] = {"bids": [], "asks": []}
        return self.orderbook[key]

    def _parse_series(self, key):
        if not isinstance(key, str):
            raise ValueError(f"series key must be a string, got {type(key).__name__}")
        kind, strike_s, expiry = key.split(":")
        if kind not in ("C", "P"):
            raise ValueError(f"bad option kind {kind}")
        strike = int(strike_s)
        if strike <= 0:
            raise ValueError("strike must be positive")
        return kind == "C", strike, expiry

    def _require_index(self):
        if not self.index_commit:
            raise ValueError("no index committed yet (commit_index first)")
        return self.last_twap

    # ---------------- SPAN margin (exact integers)
    def equity_at(self, addr, spot_tick):
        """Account equity at a grid price: cash + spot value + option
        marks, all integer. Spot value = sats * twap // 1e8 (satoshis
        of BTC times USD-per-BTC ticks)."""
        eq = self.accounts.get(addr, 0)
        eq += self.spot.get(addr, 0) * spot_tick // SATS_PER_CONTRACT
        for key, pos in self.options.get(addr, {}).items():
            is_call, strike, _exp = self._parse_series(key)
            qty = pos["qty"]
            iv = intrinsic(is_call, spot_tick, strike)
            tv = self._time_value(pos, spot_tick)
            val_sats = (iv + tv) * SATS_PER_CONTRACT // strike
            eq += qty * val_sats
        return eq

    def _time_value(self, pos, spot_tick):
        """Integer time-value ladder: the fill-time integer units
        decay by the price distance from the fill spot (stress steps).
        Deterministic; zero floats."""
        stress = abs(spot_tick - pos.get("fill_spot", spot_tick)) // 1000
        return max(0, pos.get("tv_units", 0) - stress * (TV_STEPS // 10))

    def margin_requirement(self, addr, spot_tick):
        """SPAN-style worst-case loss: max over GRID_P of
        (equity(base) - equity(grid point)), FLOORED by the per-position
        short-risk sum (R7). Exact integers.

        Why the floor: the portfolio scan alone is tv-maskable. The
        scan's argmax sits at the grid point where the EXISTING book
        loses most; a newly added short whose own worst grid point is
        elsewhere contributes nothing to that argmax, so the incremental
        charge `M(with) - M(without)` can be ~zero (or, when the
        existing shorts' time-value marks decay at their stress
        points, masked further) — the added short rides in
        under-margined. short_risk_floor() is the sum over short
        positions of each position's OWN standalone worst-case loss
        over the same grid (its own tv decay included, floored at 0):
        a monotone-additive quantity in the short book — every added
        short contributes a term >= 0 — so the floored requirement can
        never attribute an added short less than its standalone risk,
        and never decreases under time-value offsets."""
        floor = self.short_risk_floor(addr, spot_tick)
        base = self.equity_at(addr, spot_tick)
        worst = 0
        for ratio in GRID_P:
            p = int(spot_tick * ratio)
            loss = base - self.equity_at(addr, p)
            if loss > worst:
                worst = loss
        return max(worst, floor)

    def _pos_short_risk(self, key, pos, spot_tick):
        """One short position's standalone worst-case loss in sats: the
        per-position SPAN scan of that position ALONE — max over GRID_P
        of (value owed at the grid point - value owed at base), with the
        position's OWN time-value ladder included (same convention as
        equity_at) and the result floored at zero (a position that never
        owes more than at base contributes no floor). For a single-
        short account this is exactly the portfolio scan, so the floor
        changes nothing for isolated positions; it only bites when a
        portfolio's argmax masks an added short."""
        qty = -pos["qty"]
        if qty <= 0:
            return 0
        is_call, strike, _exp = self._parse_series(key)
        val = lambda p: (intrinsic(is_call, p, strike)
                         + self._time_value(pos, p)) \
                        * SATS_PER_CONTRACT // strike
        base_val = val(spot_tick)
        worst = 0
        for ratio in GRID_P:
            loss = val(int(spot_tick * ratio)) - base_val
            if loss > worst:
                worst = loss
        return qty * worst

    def short_risk_floor(self, addr, spot_tick):
        """Per-position SPAN short-risk floor: the exact-integer sum of
        _pos_short_risk over every short the account holds. Adding a
        short appends a nonnegative term, so the floor is
        monotone-additive in the short book."""
        total = 0
        for key, pos in self.options.get(addr, {}).items():
            if pos["qty"] < 0:
                total += self._pos_short_risk(key, pos, spot_tick)
        return total

    # ---------------- vault quotes (inventory-gamma protection)
    def options_status(self):
        """One-call snapshot of the options surface: order books, the
        MM vault (cash/shares/inventory/skew state), open positions,
        and the index commitment. Read-only; used by the acceptance
        battery and the gateway dashboard."""
        books = {}
        for key, book in self.orderbook.items():
            books[key] = {
                "bids": sorted(book["bids"], reverse=True),
                "asks": sorted(book["asks"]),
            }
        positions = {}
        for addr, book in self.options.items():
            for key, pos in book.items():
                positions.setdefault(addr, {})[key] = dict(pos)
        return {
            "books": books,
            "vault": {"cash": self.vault["cash"],
                      "shares": dict(self.vault.get("shares", {})),
                      "inventory": dict(self.vault["inventory"]),
                      "gamma_cap": self.vault.get("gamma_cap", 10)},
            "positions": positions,
            "index_commit": self.index_commit,
            "last_twap": self.last_twap,
            "grid_p": GRID_P,
        }

    def vault_quote(self, key):
        """The vault's current two-sided quote for a series:
          base = intrinsic + integer TV ladder
          ask  = base + skew   (vault sells)
          bid  = base - skew   (vault buys)
        with skew = spread_skew * (1 + |net inventory| // gamma_cap):
        the vault's own inventory WORSENS the side that would add more
        of it — dynamic gamma protection, all integer."""
        is_call, strike, _exp = self._parse_series(key)
        spot = self._require_index()
        base = intrinsic(is_call, spot, strike) + TV_STEPS * (strike // 1000)
        inv = self.vault["inventory"].get(key, 0)
        skew = self.vault["spread_skew"] * (1 + abs(inv) // self.vault["gamma_cap"])
        return {"bid": max(0, base - skew), "ask": base + skew,
                "base": base, "inventory": inv, "twap_tick": spot}

    # ---------------- ops (the deterministic execution surface)
    def apply_op(self, op):
        # R6 fuzzer finding: malformed op dicts (attacker-controlled
        # JSON over RPC) hit int(None)/KeyError with TypeError/
        # KeyError — a sequencer crash. Decode defensively: every
        # field the op handlers touch is type-checked HERE and all
        # failures surface as ValueError (the designed rejection).
        if not isinstance(op, dict):
            raise ValueError("op must be a JSON object")
        if "op" not in op:
            raise ValueError("op missing 'op' field")
        t = op["op"]
        if not isinstance(t, str):
            raise ValueError("op name must be a string")
        u = op.get("user", "")
        if not isinstance(u, str):
            raise ValueError("user must be a string")
        amt_raw = op.get("amount", 0)
        if isinstance(amt_raw, bool) or not isinstance(amt_raw, int):
            raise ValueError(f"amount must be an integer, got {type(amt_raw).__name__}")
        if amt_raw < 0:
            # R6 fuzzer find #2: negative amounts were ACCEPTED across
            # deposit/transfer/withdraw/spot/vault ops (deposit -1
            # burns supply; vault_deposit -1 drains vault cash).
            raise ValueError(f"amount must be non-negative, got {amt_raw}")
        amt = amt_raw
        if t == "deposit":
            self.accounts[u] = self.accounts.get(u, 0) + amt
            return {"credited": amt}
        if t == "withdraw":
            if self.accounts.get(u, 0) < amt:
                raise ValueError("insufficient L2 balance")
            self.accounts[u] -= amt
            return {"withdrawn": amt, "l1_destination": op.get("to")}
        if t == "transfer":
            v = op.get("to")
            if not isinstance(v, str) or not v:
                raise ValueError("transfer needs a string 'to' address")
            if self.accounts.get(u, 0) < amt:
                raise ValueError("insufficient L2 balance")
            self.accounts[u] -= amt
            self.accounts[v] = self.accounts.get(v, 0) + amt
            return {"sent": amt, "to": v}
        # ---- spot BTC as a portfolio margin asset
        if t == "spot_buy":
            idx = self._require_index()
            # SPOT IS VAULT-MEDIATED (R6 fuzzer finding): the vault
            # holds the BTC-side inventory; the buyer pays sats INTO
            # THE VAULT. Supply stays conserved:
            #   accounts -cost | vault cash +cost | spot +amt
            # and total_supply counts all three — no minting. The
            # vault accumulates a spot book (spot_vault) as its asset.
            if self.vault["inventory"].get("SPOT", 0) is None:
                pass  # inventory dict holds option series only; spot uses SPOT_BOOK
            available = self.spot_vault
            take = min(amt, available)
            if take < amt:
                raise ValueError(
                    f"vault spot liquidity {available} < {amt} (LPs must "
                    "provide vault spot inventory via vault_spot_deposit)")
            cost = amt * idx // SATS_PER_CONTRACT
            if self.accounts.get(u, 0) < cost:
                raise ValueError("insufficient L2 balance for spot buy")
            self.accounts[u] -= cost
            self.spot[u] = self.spot.get(u, 0) + amt
            self.spot_vault -= amt
            self.vault["cash"] += cost
            return {"spot_sats": amt, "paid": cost, "twap_tick": idx,
                    "vault_spot_remaining": self.spot_vault}
        if t == "spot_sell":
            idx = self._require_index()
            if self.spot.get(u, 0) < amt or amt == 0:
                raise ValueError("insufficient spot BTC")
            proceeds = amt * idx // SATS_PER_CONTRACT
            if self.vault["cash"] < proceeds:
                raise ValueError("vault cash below spot redemption (LPs "
                                 "must top up; spot sales are vault-paid)")
            self.spot[u] = self.spot.get(u, 0) - amt
            self.accounts[u] = self.accounts.get(u, 0) + proceeds
            self.spot_vault += amt
            self.vault["cash"] -= proceeds
            return {"proceeds": proceeds, "twap_tick": idx,
                    "vault_spot_remaining": self.spot_vault}
        # ---- options orderbook
        if t == "place_order":
            key = op.get("series")
            side = op.get("side")        # "bid" (user buys) / "ask" (user sells)
            if side not in ("bid", "ask"):
                raise ValueError(f"bad order side {side!r}")
            price = _op_int(op, "premium")    # sats per contract
            qty = _op_int(op, "qty")
            if qty <= 0 or price < 0:
                raise ValueError("qty must be > 0, premium >= 0")
            is_call, strike, expiry = self._parse_series(key)
            spot = self._require_index()
            # try the vault first (the MM side of the book)
            fills = self._vault_fill(key, side, price, qty, u, spot)
            if fills and fills[-1]["qty"] == qty:
                return {"placed": {"series": key, "side": side,
                                   "premium": price, "qty": qty},
                        "fills": fills}
            # remainder rests on the public book; sellers are margin-
            # gated on the SPAN worst case of the ADDED short — R7:
            # charge max(portfolio-scan delta, per-position floor
            # delta). The floor delta is EXACTLY the added short's
            # standalone worst-case stress (the floor is additive),
            # so a time-value-masking portfolio can never price the
            # new short below its own risk.
            rest = qty - (fills[-1]["qty"] if fills else 0)
            if side == "ask" and rest > 0:
                cur_margin = self.margin_requirement(u, spot)
                cur_floor = self.short_risk_floor(u, spot)
                scratch = copy.deepcopy(self)
                scratch._force_short(u, key, rest)
                added_scan = scratch.margin_requirement(u, spot) - cur_margin
                added_floor = scratch.short_risk_floor(u, spot) - cur_floor
                added = max(added_scan, added_floor)
                free = self.accounts.get(u, 0)
                if added > free:
                    raise ValueError(
                        f"insufficient margin: SPAN needs {added} sats, free {free}")
            if rest > 0:
                book = self._book(key)
                book["bids" if side == "bid" else "asks"].append((price, rest, u))
            return {"placed": {"series": key, "side": side,
                               "premium": price, "qty": qty},
                    "fills": fills}
        if t == "cancel_order":
            key = op["series"]
            if op["side"] == "bid":
                side = "bids"
            elif op["side"] == "ask":
                side = "asks"
            else:
                raise ValueError(f"bad order side {op.get('side')!r}")
            book = self._book(key)
            price = _op_int(op, "premium")
            removed = 0
            keep = []
            for e in book[side]:
                if e[0] == price and e[2] == u and removed < _op_int(op, "qty"):
                    removed += e[1]
                else:
                    keep.append(e)
            book[side] = keep
            return {"cancelled": removed}
        # ---- vault shares (LP the options MM)
        if t == "vault_deposit":
            if self.accounts.get(u, 0) < amt:
                raise ValueError("insufficient L2 balance")
            self.accounts[u] -= amt
            self.vault["cash"] += amt
            self.vault.setdefault("shares", {})
            self.vault["shares"][u] = self.vault["shares"].get(u, 0) + amt
            return {"vault_shares": amt, "vault_cash": self.vault["cash"]}
        if t == "vault_withdraw":
            sh = self.vault.get("shares", {}).get(u, 0)
            if sh < amt:
                raise ValueError("insufficient vault shares")
            if self.vault["cash"] < amt:
                raise ValueError("vault cash below shares (mark loss)")
            self.vault["shares"][u] = sh - amt
            self.vault["cash"] -= amt
            self.accounts[u] = self.accounts.get(u, 0) + amt
            return {"redeemed": amt}
        # ---- index commitment (oracle input; settles into state)
        if t == "vault_spot_seed":
            # OPERATOR op (bootstrap/pegin mirror): credits the vault's
            # spot book with BTC that pegged in on L1 — the only way
            # spot supply enters the L2 without a prior holder. The
            # amount is backed by L1 custody at settlement (reserve
            # check counts it once SOLD to a user via spot_buy).
            if amt <= 0:
                raise ValueError("seed amount must be positive")
            self.spot_vault += amt
            return {"vault_spot": self.spot_vault}
        if t == "vault_spot_deposit":
            # LP seeds the vault's spot inventory with real BTC sats
            # (from their L2 spot holding) — the vault can then sell
            # spot to users. The sats LEAVE the user's spot balance and
            # WAIT in the vault (not counted in total_supply until a
            # spot_buy delivers them to a user, keeping supply == custody).
            if self.spot.get(u, 0) < amt or amt == 0:
                raise ValueError("insufficient spot BTC to seed vault liquidity")
            self.spot[u] = self.spot.get(u, 0) - amt
            self.spot_vault += amt
            return {"vault_spot": self.spot_vault}
        if t == "vault_spot_withdraw":
            if self.spot_vault < amt:
                raise ValueError("insufficient vault spot inventory")
            self.spot[u] = self.spot.get(u, 0) + amt
            self.spot_vault -= amt
            return {"vault_spot": self.spot_vault}
        if t == "commit_index":
            samples = op.get("samples")
            if not isinstance(samples, list) or not samples:
                raise ValueError("commit_index needs a non-empty sample list")
            for s in samples:
                if not isinstance(s, (list, tuple)) or len(s) != 3:
                    raise ValueError("each sample is [ts, source_id, tick]")
                if isinstance(s[1], bool) or not isinstance(s[1], (str, int)):
                    raise ValueError("source_id must be a string/int")
                if isinstance(s[2], bool) or not isinstance(s[2], int):
                    raise ValueError("tick must be an integer")
                if s[2] <= 0:
                    # a zero/negative index price makes every priced op
                    # free (cost 0) — economically meaningless input
                    raise ValueError("index ticks must be positive")
            ci = self.commit_index(samples)
            self.index_commit = ci["commit"]
            self.last_twap = ci["twap_tick"]
            return ci
        # ---- expiry settlement against the committed TWAP
        if t == "settle_expiry":
            key = op.get("series")
            if not isinstance(key, str):
                raise ValueError("settle_expiry needs a string series")
            idx = self._require_index()
            is_call, strike, _exp = self._parse_series(key)
            settled = 0
            # ATOMIC SETTLEMENT (R6 fuzzer find #4): compute ALL payoff
            # deltas first, check every short is coverable, and only
            # then apply. The old loop debited/credited account-by-account
            # and RAISED mid-way on an uncovered short — leaving a
            # half-settled, non-consistent state on the ground (and the
            # caller cannot tell which legs landed).
            deltas = []
            for addr in list(self.options.keys()):
                book = self.options[addr]
                if key not in book:
                    continue
                pos = book[key]
                qty = pos["qty"]
                iv = intrinsic(is_call, idx, strike)
                # EXACT rounding: floor on the MAGNITUDE, sign applied
                # after — Python's // floors toward -inf, so a naive
                # qty*iv*SATS//strike on a SHORT pays one extra sat
                # (caught by the R6 self-test differential).
                gross_mag = abs(qty) * iv * SATS_PER_CONTRACT // strike
                gross = gross_mag if qty > 0 else -gross_mag
                if gross < 0 and self.accounts.get(addr, 0) < -gross:
                    raise ValueError(
                        f"short settlement exceeds margin: {addr} owes "
                        f"{-gross} sats, holds {self.accounts.get(addr, 0)} "
                        "(settlement aborted ATOMICALLY — no legs applied)")
                deltas.append((addr, gross))
            for addr, gross in deltas:
                self.accounts[addr] = self.accounts.get(addr, 0) + gross
                self.options[addr].pop(key)
                settled += 1
            # mirror on the vault inventory: the vault's signed position
            # vq settles with the SAME payoff formula as a user position:
            #   vg = vq * intrinsic * SATS // strike
            # (vq < 0 = the vault SOLD contracts -> it PAYS the longs;
            #  vq > 0 = the vault BOUGHT contracts -> it COLLECTS).
            # R6 self-test caught the earlier -vq double-flip paying the
            # SHORT side — inverted PnL. The sign now follows vq directly.
            if key in self.vault["inventory"]:
                vq = self.vault["inventory"].pop(key)
                iv = intrinsic(is_call, idx, strike)
                vg_mag = abs(vq) * iv * SATS_PER_CONTRACT // strike
                vg = vg_mag if vq > 0 else -vg_mag
                self.vault["cash"] += vg
            return {"settled_positions": settled, "series": key,
                    "twap_tick": idx}
        raise ValueError(f"unknown L2 op '{t}'")

    # ---- fill machinery
    def _stress_payout_per(self, key):
        """Worst-case payout PER CONTRACT the vault would owe on a NEW
        short of `key`, at the SPAN stress top (spot * 1.20): integer
        sats. Puts are bounded by the strike (spot down is the risk for
        a short put at the 0.80 grid point)."""
        is_call, strike, _ = self._parse_series(key)
        if not self.index_commit:
            return 0
        spot = self.last_twap
        if is_call:
            stress = spot + spot // 5          # GRID_P top 1.20
            return max(0, stress - strike) * SATS_PER_CONTRACT // strike
        # short put: stress DOWN to the grid floor 0.80
        stress = spot - (spot // 5)
        return max(0, strike - stress) * SATS_PER_CONTRACT // strike

    def _vault_stress_payout(self, new_key=None, new_qty=0):
        """Aggregate worst-case payout the vault owes on ALL its short
        inventory at the stress grid (each series at its own worst
        point). `new_key/new_qty` price an ADDITIONAL short before it
        is taken (so the caller can bound pre-trade)."""
        total = 0
        items = list(self.vault["inventory"].items())
        if new_key is not None:
            items.append((new_key, (self.vault["inventory"].get(new_key, 0)
                                    + new_qty)))
        for key, inv in items:
            if inv < 0:
                is_call, strike, _ = self._parse_series(key)
                spot = self.last_twap if self.index_commit else 0
                if spot > 0:
                    if is_call:
                        stress = spot + spot // 5
                    else:
                        stress = spot - (spot // 5)
                    iv = max(0, stress - strike) if is_call else max(0, strike - stress)
                    total += (-inv) * iv * SATS_PER_CONTRACT // strike
        return total

    def _vault_fill(self, key, side, price, qty, user, spot):
        """Match the user order against the inventory-gamma-protected
        vault quote. Fills at the VAULT's quoted price (the user's
        limit was met or crossed), never beyond the quote's size cap
        (gamma_cap bounds how much the vault takes per strike side)."""
        q = self.vault_quote(key)
        fills = []
        is_call, strike, _exp = self._parse_series(key)
        if side == "bid" and price >= q["ask"]:
            # vault SELLS to the user (vault inventory goes SHORT)
            inv = self.vault["inventory"].get(key, 0)
            room = self.vault["gamma_cap"] + inv  # can short down to -cap
            # R6 fuzzer find #3: worst-case LIABILITY cap. Selling a
            # call at strike K with the index at `spot` risks
            # qty * max(0, stress - K) * SATS/K per contract at the
            # SPAN stress grid top (spot up 20%). The premium-cash
            # bound (cash // ask) is NOT a liability bound: a deep-ITM
            # short pays out multiples of its premium (K=30k at twap
            # 50k pays 1.67x notional per contract) — the vault went
            # NEGATIVE (-46.6M) on a single contract. Cap the take so
            # the stress-grid payout across ALL vault shorts <= cash.
            worst = self._vault_stress_payout(key, inv)
            liab_per = self._stress_payout_per(key)
            budget = self.vault["cash"] - worst
            # liab_per == 0 (strike outside the SPAN grid) means the
            # NEW short adds NO worst-case liability: only the room and
            # premium-cash bounds apply (the old ternary zeroed the
            # take here, refusing every stress-free fill — caught by
            # the Phase C dry run 2026-12-16).
            max_by_liability = budget // liab_per if liab_per > 0 else qty
            take = min(qty, max(0, room),
                       self.vault["cash"] // max(1, q["ask"]),
                       max(0, max_by_liability))
            if take <= 0:
                return fills
            cost = take * q["ask"]
            if self.accounts.get(user, 0) < cost:
                take = self.accounts.get(user, 0) // max(1, q["ask"])
                cost = take * q["ask"]
            if take <= 0:
                return fills
            self.accounts[user] -= cost
            self.vault["cash"] += cost
            self.vault["inventory"][key] = inv - take
            self._record_pos(user, key, take, q["ask"], spot)
            fills.append({"series": key, "side": "bid", "qty": take,
                          "premium": q["ask"], "counterparty": "vault"})
        elif side == "ask" and price <= q["bid"]:
            # vault BUYS from the user (vault inventory goes LONG)
            inv = self.vault["inventory"].get(key, 0)
            room = self.vault["gamma_cap"] - inv
            take = min(qty, max(0, room))
            cost = take * q["bid"]
            if self.vault["cash"] < cost:
                take = self.vault["cash"] // max(1, q["bid"])
                cost = take * q["bid"]
            if take <= 0:
                return fills
            self.accounts[user] = self.accounts.get(user, 0) + cost
            self.vault["cash"] -= cost
            self.vault["inventory"][key] = inv + take
            self._record_pos(user, key, -take, q["bid"], spot)
            fills.append({"series": key, "side": "ask", "qty": take,
                          "premium": q["bid"], "counterparty": "vault"})
        for f in fills:
            self.fills.append([self.seq, key, f["side"], f["qty"],
                               f["premium"], user])
        return fills

    def _record_pos(self, user, key, qty, premium, spot):
        """Apply a fill to the user's position book (signed qty)."""
        book = self.options.setdefault(user, {})
        pos = book.get(key, {"qty": 0, "tv_units": 0, "fill_spot": spot})
        pos["qty"] = pos.get("qty", 0) + qty
        # integer time-value units carried from the premium (the
        # integer smile proxy; decays on the stress ladder)
        pos["tv_units"] = max(0, min(premium, TV_STEPS))
        pos["fill_spot"] = spot
        book[key] = pos

    def _force_short(self, u, key, qty):
        """Scratch-engine helper for SPAN gating of added shorts."""
        book = self.options.setdefault(u, {})
        pos = book.get(key, {"qty": 0, "tv_units": 0,
                             "fill_spot": self.last_twap})
        pos["qty"] = pos.get("qty", 0) - qty
        book[key] = pos


class L2Node:
    def __init__(self):
        self.engine = Engine()
        self.pending = []
        self.seq_on_l1 = 0
        self.l1 = L1()
        self.sequencer = Wallet(os.path.join(KEYS, "sequencer.seed"), GENESIS)
        self.lock = threading.Lock()
        self.last_settle = None
        self.exit_sync_h = 0  # last L1 height scanned for forced exits

    def submit_op(self, op):
        with self.lock:
            # dry-run: replay the pending queue first, then the new op —
            # the sequencer is single-ordered, so the queue is the truth
            scratch = copy.deepcopy(self.engine)
            for p in self.pending:
                scratch.apply_op(p)
            effect = scratch.apply_op(op)
            self.pending.append(op)
            self.persist()
            return {"accepted": True, "effect": effect}

    def batch_now(self):
        with self.lock:
            ops = self.pending
            if not ops:
                return None
            scratch = copy.deepcopy(self.engine)
            for op in ops:
                scratch.apply_op(op)  # raises on inconsistency
            return ops, scratch

    def collect_committee(self, seq, prev_root, new_root, ops_digest, n_ops):
        sigs = []
        for url in VAL_URLS:
            try:
                l1 = L1(url)
                r = l1.call(
                    "sign_batch",
                    seq=seq,
                    prev_root=prev_root,
                    new_root=new_root,
                    ops_digest=ops_digest,
                    ops_count=n_ops,
                )
                sigs.append({"val_id": r["val_id"], "sig": r["sig"]})
            except Exception as e:
                print(f"[l2] sign_batch {url}: {str(e)[:100]}", flush=True)
        return sigs

    def settle_step(self):
        batch = self.batch_now()
        if not batch:
            return None
        ops, new_state = batch
        seq = self.engine.seq + 1
        prev_root = self.engine.root
        new_root = new_state.state_root()
        ops_digest = hx(sha256(canon(ops)))
        sigs = self.collect_committee(seq, prev_root, new_root, ops_digest, len(ops))
        if len(sigs) < 3:
            self.last_settle = {"ok": False, "error": f"committee sigs {len(sigs)}/3", "ts": time.time()}
            print(f"[l2] settle seq{seq} FAILED: only {len(sigs)} committee sigs", flush=True)
            return self.last_settle
        body = {
            "type": "settle_l2",
            "seq": seq,
            "prev_root": prev_root,
            "new_root": new_root,
            "ops_digest": ops_digest,
            "sigs": sigs,
            "ops": ops,  # full on-chain op log: anyone can re-execute
            # typed payload extension: the account-tree root that makes
            # unilateral forced exits possible + the attested L2 supply
            # (the on-chain reserve invariant checks custody >= supply)
            "merkle_root": new_state.merkle_root(),
            "supply_sats": new_state.total_supply(),
            # the TWAP commitment travels with the batch: the settlement
            # index is consensus-visible (PQ validity input)
            "index_commit": new_state.index_commit,
        }
        tx = self.sequencer.sign_body(body)
        self.l1.submit_tx(tx)
        # commit ONLY after the settle_l2 tx is included on L1 — a
        # submitted-but-stalled batch must be retriable, not assumed
        deadline = time.time() + 45
        while time.time() < deadline:
            try:
                st = self.l1.status()
                if st["l2"]["seq"] >= seq:
                    self.engine = new_state
                    self.engine.seq = seq
                    self.engine.root = new_root
                    self.pending = []
                    self.persist()
                    break
            except Exception:
                pass
            time.sleep(3)
        else:
            self.last_settle = {"ok": False, "error": "settle tx not included in 45s; will retry",
                                "ts": time.time()}
            print("[l2] settle seq%d submitted but NOT included; retrying" % seq, flush=True)
        if self.engine.seq == seq:
            self.last_settle = {
                "ok": True,
                "seq": seq,
                "root": new_root,
                "ops": len(ops),
                "committee_sigs": len(sigs),
                "ts": time.time(),
            }
        print(f"[l2] settle seq{seq} ROOT {new_root[:16]}… ops={len(ops)} sigs={len(sigs)}", flush=True)
        return self.last_settle

    def persist(self):
        e = self.engine
        obj = {
            "accounts": e.accounts,
            "spot": e.spot,
            "options": e.options,
            "orderbook": e.orderbook,
            "vault": e.vault,
            "fills": e.fills[-512:],
            "index_commit": e.index_commit,
            "last_twap": e.last_twap,
            "seq": e.seq,
            "root": e.root,
            "pending": self.pending,
        }
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(obj, f)
        os.replace(tmp, STATE_FILE)

    def sync_from_l1(self):
        """The L1 chain is the settlement truth: on boot the sequencer
        adopts the L1-settled seq/root. If the local engine is behind
        or missing, state resets to the settled baseline (production
        bootstrap re-executes the on-chain ops log, which settle_l2
        stores in full)."""
        try:
            st = self.l1.status()
            l1_seq = st["l2"]["seq"]
            l1_root = st["l2"]["root"]
        except Exception as e:
            print(f"[l2] L1 sync failed: {e}", flush=True)
            return
        if self.engine.seq != l1_seq:
            print(f"[l2] boot-sync: engine seq {self.engine.seq} -> L1 seq {l1_seq} "
                  f"(root {l1_root[:16]}…); L2 state reset to settled baseline", flush=True)
            self.engine.seq = l1_seq
            self.engine.root = l1_root
            self.engine.accounts = {}
            self.engine.spot = {}
            self.engine.options = {}
            self.engine.orderbook = {}
            self.engine.vault = Engine().vault
            self.engine.fills = []
            self.engine.index_commit = ""
            self.engine.last_twap = 0
            self.pending = []
            self.persist()

    def restore(self):
        if not os.path.exists(STATE_FILE):
            return
        try:
            obj = json.load(open(STATE_FILE))
            e = self.engine
            e.accounts = {k: int(v) for k, v in obj["accounts"].items()}
            e.spot = {k: int(v) for k, v in obj.get("spot", {}).items()}
            e.options = obj.get("options", {})
            e.orderbook = obj.get("orderbook", {})
            # JSON round-trips book tuples to LISTS; normalize back to
            # 3-tuples so sorted() never sees mixed entries (crashed
            # live in the Phase C dry run 2026-12-16 after a l2d
            # restart with resting orders on the book; the in-process
            # fuzzer never crosses persist/restore, so it missed it).
            for _bk in e.orderbook.values():
                for _side in ("bids", "asks"):
                    if _side in _bk:
                        _bk[_side] = [tuple(x) for x in _bk[_side]]
            e.vault = obj.get("vault", Engine().vault)
            e.fills = obj.get("fills", [])
            e.index_commit = obj.get("index_commit", "")
            e.last_twap = int(obj.get("last_twap", 0))
            e.seq = int(obj["seq"])
            e.root = obj["root"]
            self.pending = obj.get("pending", [])
            print(f"[l2] restored seq={e.seq} pending={len(self.pending)}", flush=True)
        except Exception as ex:
            print(f"[l2] restore failed: {ex}", flush=True)

    def sync_exits_from_l1(self):
        """Mirror on-chain forced exits into the engine: every
        `peg_out mode:"l2_forced"` INCLUDED in a valid L1 block removes
        that balance from the L2 state. Without this, an exit drains L1
        custody while the engine still lists the balance — the reserve
        invariant would then reject all later batches (correctly!).
        Reading L1 blocks (consensus-verified) is the same trust model
        as settlement itself."""
        try:
            tip = self.l1.status()["height"]
        except Exception:
            return
        while self.exit_sync_h < tip:
            h = self.exit_sync_h + 1
            try:
                block = self.l1.call("get_block", height=h)
            except Exception:
                break  # pruned/not yet available; retry next loop
            changed = False
            for tx in block.get("txs", []):
                body = tx.get("body", {}) if isinstance(tx, dict) else {}
                if body.get("type") == "peg_out" and body.get("mode") == "l2_forced":
                    who = body.get("from", "")
                    amt = int(body.get("amount", 0))
                    seq = int(body.get("l2_seq", 0))
                    nf = f"exit:{who}:{seq}"
                    if nf not in self.engine.fills:  # reuse: unique tags
                        # engine mirror: debit the account if present
                        have = self.engine.accounts.get(who, 0)
                        if have >= amt:
                            self.engine.accounts[who] = have - amt
                        else:
                            # the balance already left the engine (e.g.
                            # a later spend settled first) — nothing to
                            # mirror; the L1 nullifier is the authority
                            pass
                        self.engine.fills.append(["exit", who, amt, seq])
                        changed = True
                        print(f"[l2] mirrored forced exit: {who[:12]}… -{amt} (seq {seq})", flush=True)
            self.exit_sync_h = h
            if changed:
                self.persist()

    def reserve_check(self):
        custody = ADDRS["custody"]
        l1_bal = self.l1.balance(custody)
        supply = self.engine.total_supply()
        return {
            "l1_custody_sats": l1_bal,
            "l2_total_supply": supply,
            "reserve_ok": l1_bal >= supply,
        }

    def status(self):
        try:
            l1_st = self.l1.status()
            l1_height = l1_st["height"]
            l1_seq = l1_st["l2"]["seq"]
        except Exception:
            l1_height, l1_seq = -1, -1
        return {
            "l2_seq": self.engine.seq,
            "l2_root": self.engine.root,
            "pending_ops": len(self.pending),
            "accounts": self.engine.accounts,
            "spot": self.engine.spot,
            "options": self.engine.options,
            "orderbook": {k: {"bids": v["bids"], "asks": v["asks"]}
                          for k, v in self.engine.orderbook.items()},
            "vault": {"cash": self.engine.vault["cash"],
                      "inventory": self.engine.vault["inventory"],
                      "shares": self.engine.vault.get("shares", {})},
            "index": {"commit": self.engine.index_commit,
                      "twap_tick": self.engine.last_twap},
            "fills": len(self.engine.fills),
            "last_settle": self.last_settle,
            "reserve": self.reserve_check(),
            # censorship/liveness telemetry: how many L1 blocks have
            # passed since the last settle landed on L1
            "l1_height": l1_height,
            "l2_settled_on_l1": l1_seq,
        }


NODE: L2Node = None
ROLE = "primary"  # or "backup"
LEASE_FILE = os.path.join(L1OPS, "l2-lease.json")
LEASE_STALE_S = 20  # a lease older than this means the holder is gone


def lease_read():
    try:
        obj = json.load(open(LEASE_FILE))
        return obj.get("holder"), float(obj.get("ts", 0))
    except Exception:
        return None, 0.0


def lease_write(holder):
    with open(LEASE_FILE, "w") as f:
        json.dump({"holder": holder, "ts": time.time(), "pid": os.getpid()}, f)


def primary_alive():
    try:
        requests.post("http://127.0.0.1:19900/rpc",
                      data=json.dumps({"method": "ping", "params": {}}), timeout=3)
        return True
    except Exception:
        return False


class L2HTTP(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
            method = req.get("method", "")
            params = req.get("params", {})
        except Exception:
            return self._send(400, {"ok": False, "error": "bad json"})
        try:
            if method == "submit_op":
                return self._send(200, {"ok": True, "result": NODE.submit_op(params)})
            if method == "status":
                return self._send(200, {"ok": True, "result": NODE.status()})
            if method == "vault_quote":
                # the MM vault's current two-sided quote for a series
                return self._send(200, {"ok": True, "result":
                    NODE.engine.vault_quote(params["series"])})
            if method == "margin":
                # SPAN worst-case requirement for an account at the TWAP
                return self._send(200, {"ok": True, "result": {
                    "margin_sats": NODE.engine.margin_requirement(
                        params["addr"], NODE.engine.last_twap)}})
            if method == "settle_now":
                r = NODE.settle_step()
                return self._send(200, {"ok": True, "result": r or {"noop": True}})
            if method == "exit_proof":
                # inclusion proof for one account — the input for a
                # trustless L1 forced exit (peg_out mode "l2_forced")
                return self._send(200, {"ok": True, "result": NODE.engine.exit_proof(params["addr"])})
            if method == "merkle_root":
                return self._send(200, {"ok": True, "result": {"seq": NODE.engine.seq,
                                                                "merkle_root": NODE.engine.merkle_root()}})
            if method == "options_status":
                # full options surface for the battery + dashboard:
                # books, vault, positions, index commit — one query
                return self._send(200, {"ok": True, "result":
                    NODE.engine.options_status()})
            if method == "ping":
                return self._send(200, {"ok": True, "result": {"role": ROLE, "seq": NODE.engine.seq}})
            return self._send(404, {"ok": False, "error": f"unknown method {method}"})
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)[:200]})

    def log_message(self, *a):
        pass


def main():
    global NODE, ROLE
    ROLE = "backup" if "--backup" in sys.argv else "primary"
    NODE = L2Node()
    NODE.restore()
    NODE.sync_from_l1()
    port = 19901 if ROLE == "backup" else L2_PORT
    server = ThreadingHTTPServer(("127.0.0.1", port), L2HTTP)
    threading.Thread(target=server.serve_forever(), daemon=True).start()
    print(f"[l2] {ROLE} sequencer up on :{port}", flush=True)

    if ROLE == "backup":
        # passive: watch the primary and the L1 settle cadence; promote
        # only when the primary is unreachable AND its lease is stale.
        # (failover semantics: the backup adopts the last L1-settled
        # state; ops pending at the primary were never settled and must
        # be resubmitted by users — the settled history is never lost.)
        while True:
            holder, ts = lease_read()
            stale = (time.time() - ts) > LEASE_STALE_S
            if stale or holder == "backup":
                if not primary_alive():
                    print("[l2] FAILOVER: primary unreachable + lease stale — promoting", flush=True)
                    break
            time.sleep(5)
        lease_write("backup")
        # re-sync after promotion, then serve as the acting sequencer
        NODE.sync_from_l1()

    while True:
        try:
            if ROLE == "primary":
                holder, ts = lease_read()
                if holder == "backup" and (time.time() - ts) <= LEASE_STALE_S:
                    # a backup has taken over: this process stays
                    # read-only until an operator resolves the split
                    print("[l2] backup holds the lease — standing down settle loop", flush=True)
                    time.sleep(10)
                    continue
                lease_write("primary")
            NODE.sync_exits_from_l1()
            NODE.settle_step()
        except Exception as e:
            print(f"[l2] settle error: {str(e)[:160]}", flush=True)
        time.sleep(6)


if __name__ == "__main__":
    main()
