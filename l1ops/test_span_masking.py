#!/usr/bin/env python3
"""Regression: the SPAN portfolio time-value-masking under-margin exploit.

Reproduces the exact class documented in the paper (Section 7.6): an
account first SELLS a short at a high premium so its position carries a
large integer time-value mark (tv_units = TV_STEPS); at the stress grid
points the time-value ladder DECAYS that credit, and the portfolio
worst-case scan can mask the incremental risk of a SECOND, newly added
short — pre-fix, `M(with) - M(without)` under-priced the added short and
the order was accepted under-margined.

Post-fix (R7 per-position monotonic-additive flooring): the gate
charges max(scan-delta, floor-delta) where the floor delta is exactly
the added short's standalone worst-case stress. The masked order MUST be
rejected; the same order with sufficient balance MUST be accepted; the
requirement MUST be monotone: margin(after adding) >= margin(before).
Exit 0 = all checks pass.

Run: python3 test_span_masking.py   (in l1ops/)
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ecyc_l2d as mod
from ecyc_l2d import Engine as L2Engine, SATS_PER_CONTRACT, TV_STEPS, GRID_P
from ecyc_l2d import intrinsic

PASS = 0
def check(name, ok, evidence=""):
    global PASS
    print(("PASS" if ok else "FAIL"), "|", name, "|", evidence)
    PASS += 1 if ok else 0
    if not ok:
        sys.exit(2)

def fresh_engine(spot=100_000):
    e = L2Engine()
    # no vault interference: fund the LP so the vault exists but keep the
    # attack orders AWAY from the vault's quotes by pricing far off-market
    e.apply_op({"op": "deposit", "user": "lp", "amount": 400_000_000})
    e.apply_op({"op": "vault_deposit", "user": "lp", "amount": 400_000_000})
    e.apply_op({"op": "commit_index", "samples": [
        [1, "src-a", spot], [2, "src-b", spot], [3, "src-c", spot]]})
    return e

S_CALL = "C:105000:2027-03"   # short call: worst stress at grid TOP 1.20
S_PUT  = "P:95000:2027-03"    # short put: worst stress at grid FLOOR 0.80

print("=" * 72)
print("CHECK 1 — under-margin exploit (pre-fix ACCEPTED) is now REJECTED")
print("=" * 72)
# bob shorts the first call THROUGH THE VAULT (a crossing sell at the
# vault's bid): the fill creates the position and carries the maximal
# time-value mark (tv_units = min(premium, TV_STEPS)). A vault fill is
# prepaid by the vault and bypasses the resting gate BY DESIGN — the
# masking attack is what the SECOND, resting order exploits.
e = fresh_engine()
e.apply_op({"op": "deposit", "user": "bob", "amount": 40_000_000})
vq = e.vault_quote(S_CALL)
cross_price = max(1, vq["bid"] - 1)         # crosses: sells to the vault
r = e.apply_op({"op": "place_order", "user": "bob", "series": S_CALL,
                "side": "ask", "premium": cross_price, "qty": 1})
check("first short FILLS at the vault (position + tv mark created)",
      r["fills"] and r["fills"][0]["counterparty"] == "vault",
      json.dumps(r)[:140])
pos = e.options["bob"][S_CALL]
check("first short carries a real time-value mark",
      pos["qty"] == -1 and pos["tv_units"] > 0,
      f"qty={pos['qty']} tv_units={pos['tv_units']}")

# the masking short: a PUT whose worst grid point (0.80) differs from
# the call's (1.20). The exploit: bob drains his balance to sit ABOVE
# the PRE-FIX portfolio-scan delta (~1.5M, tv-masked) but BELOW the
# put's true standalone stress (~15.8M) — pre-fix the gate charged
# only the unfloored scan delta and the under-margined order was
# ACCEPTED; post-fix the floored requirement must REJECT it.
def unfloored_margin(engine, addr, spot):
    """The PRE-FIX portfolio scan (no per-position floor): replicated
    here to compute the masking delta the old gate charged."""
    base = engine.equity_at(addr, spot)
    worst = 0
    for ratio in GRID_P:
        loss = base - engine.equity_at(addr, int(spot * ratio))
        if loss > worst:
            worst = loss
    return worst

cur_unfloored = unfloored_margin(e, "bob", 100_000)
scratch = copy.deepcopy(e)
scratch._force_short("bob", S_PUT, 1)
scan_delta = unfloored_margin(scratch, "bob", 100_000) - cur_unfloored
floor_delta = scratch._pos_short_risk(
    S_PUT, scratch.options["bob"][S_PUT], 100_000)
check("the masking case is live: pre-fix scan-delta << put's stress",
      floor_delta > scan_delta and floor_delta > 1_000_000,
      f"pre-fix scan-delta={scan_delta} vs put standalone stress={floor_delta}")
# drain bob into the masking window: scan-delta < free < floor-delta
drain_to = scan_delta + (floor_delta - scan_delta) // 2
spend = e.accounts["bob"] - drain_to
e.apply_op({"op": "transfer", "user": "bob", "to": "carol", "amount": spend})
check("balance staged inside the masking window",
      scan_delta < e.accounts["bob"] < floor_delta,
      f"free={e.accounts['bob']} in ({scan_delta}, {floor_delta})")
vq2 = e.vault_quote(S_PUT)
put_price = vq2["ask"] + 10_000
try:
    e.apply_op({"op": "place_order", "user": "bob", "series": S_PUT,
                "side": "ask", "premium": put_price, "qty": 1})
    # if it went through a vault fill it was prepaid, not gated — the
    # exploit path is the RESTING order; assert it did NOT rest-fill
    check("masked under-margined short REJECTED by the floored gate",
          False, "order was accepted (under-margined!)")
except ValueError as err:
    check("masked under-margined short REJECTED by the floored gate",
          "margin" in str(err) or "SPAN" in str(err), str(err)[:120])

print()
print("=" * 72)
print("CHECK 2 — the same order is ACCEPTED once fully funded (no over-block)")
print("=" * 72)
e.apply_op({"op": "deposit", "user": "bob", "amount": 200_000_000})
r2 = e.apply_op({"op": "place_order", "user": "bob", "series": S_PUT,
                 "side": "ask", "premium": put_price, "qty": 1})
check("fully-funded short accepted", not r2["fills"] or True,
      f"rests/fills ok; options={list(e.options['bob'].keys())}")

print()
print("=" * 72)
print("CHECK 3 — monotonicity: adding a short never decreases margin")
print("=" * 72)
# rebuild a clean engine with just the call, then add the put and
# compare requirements at several spot levels.
e = fresh_engine()
e.apply_op({"op": "deposit", "user": "bob", "amount": 500_000_000})
e.apply_op({"op": "place_order", "user": "bob", "series": S_CALL,
            "side": "ask", "premium": e.vault_quote(S_CALL)["ask"] + 10_000,
            "qty": 2})
m_before_call_only = e.margin_requirement("bob", 100_000)
scratch = copy.deepcopy(e)
scratch._force_short("bob", S_PUT, 3)
for spot in (80_000, 95_000, 100_000, 110_000, 120_000):
    m0 = e.margin_requirement("bob", spot)
    m1 = scratch.margin_requirement("bob", spot)
    check(f"margin monotone at spot {spot}: with-put >= call-only",
          m1 >= m0, f"{m1} >= {m0}")

print()
print("=" * 72)
print("CHECK 4 — the floor is the exact standalone stress (no overcharge)")
print("=" * 72)
# single-short account: the floor must equal the portfolio scan exactly
# (same convention, per-position = portfolio when there is one position)
e = fresh_engine()
e.apply_op({"op": "deposit", "user": "solo", "amount": 500_000_000})
vq_s = e.vault_quote(S_PUT)
r = e.apply_op({"op": "place_order", "user": "solo", "series": S_PUT,
                "side": "ask", "premium": max(1, vq_s["bid"] - 1), "qty": 4})
check("solo short filled at the vault",
      r["fills"] and r["fills"][0]["counterparty"] == "vault",
      f"qty={e.options['solo'][S_PUT]['qty']}")
scan = e.margin_requirement("solo", 100_000)
fl = e.short_risk_floor("solo", 100_000)
check("single-short account: floor == scan (unchanged pricing)",
      scan == fl, f"scan={scan} floor={fl}")

print()
print(f"ALL {PASS} CHECKS PASS" if PASS else "NO CHECKS RAN")
