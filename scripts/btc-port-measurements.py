#!/usr/bin/env python3
"""ECyc-SIS on Bitcoin: measurements against the live chain snapshot.

Every input below is either (a) fetched live (the snapshot JSON written
by live-btc-snapshot.py), (b) measured from the shipped ECyc-SIS
implementation, or (c) measured from the C++ port benchmark. Scenario
parameters (exposed-supply levels, whale concentrations, rate-limit
levels) are PANEL-FRAMED SCENARIOS, labelled as such — not claims
about the chain.

Panel reference (Unchained, "Can Bitcoin Upgrade Its Cryptography
Before AI or Quantum Computers Break It?"):
  * 09:25 "90% of Bitcoin's value could migrate in a couple of days"
  * 11:23 Jameson's roadmap (pick scheme -> activate -> wallets -> move coins)
  * 32:09 hash-based signatures -> bigger blocks?
  * 53:38 rate limit on coins leaving exposed addresses
  * 39:14 exposed keys (Satoshi-era) handling
"""
import json
import glob
import math
from pathlib import Path

LOGS = Path("/home/z/my-project/ecyc-sis/verification-logs")
snap_file = sorted(glob.glob(str(LOGS / "live-btc-snapshot-*.json")))[-1]
snap = json.load(open(snap_file))
out = []
say = out.append

# ---------------------------------------------------------------- inputs
PRICE = snap["price_usd_blockchain_info"]            # 48,743.32 USD
SUPPLY = snap["total_supply_btc"]                    # 20,123,050 BTC
UTXOS = snap["utxo_set_size"]                        # 162,652,733
TB = snap["tip_block"]                                # live tip block
FEE_MED = TB["fee_rate_median_sat_per_b"]             # sat/vB (size proxy)
FEE_P10, FEE_P90 = TB["fee_rate_p10_sat_per_b"], TB["fee_rate_p90_sat_per_b"]
BTC = 1e8

# ECyc-SIS measured constants — v3 profile (s=3, ℓ=16), C++ port +
# reconstructed Rust engine (2026-12-10, verification-logs v3 records)
A_SEED, PK, R_HI, Z = 32, 2976, 1152, 8192
WITNESS_FIXED = A_SEED + PK + R_HI + Z                # 12,352 B
CTX_TYPICAL = 32                                      # bytes
WITNESS = WITNESS_FIXED + 1 + CTX_TYPICAL             # 12,385 B
VERIFY_US = 2402.5                                    # measured C++ port v3
ECDSA_US = 309.0                                      # measured openssl baseline
MAX_WEIGHT = 4_000_000
BLOCKS_PER_DAY = 144

say(f"== inputs ==")
say(f"snapshot: {snap['fetched_at_utc']} tip {snap['tip_height']}")
say(f"price ${PRICE:,.2f} | supply {SUPPLY:,.0f} BTC | UTXOs {UTXOS:,.0f}")
say(f"fee rates (sat/vB): p10 {FEE_P10:.2f} / median {FEE_MED:.2f} / p90 {FEE_P90:.2f}")
say(f"ECyc-SIS witness (canonical): {WITNESS_FIXED:,} B fixed + 1 + {CTX_TYPICAL} ctx = {WITNESS:,} B")
say(f"verify: ECyc-SIS {VERIFY_US:.1f} us vs openssl secp256k1 ECDSA {ECDSA_US:.1f} us "
    f"({VERIFY_US/ECDSA_US:.1f}x on this machine)")

# ------------------------------------------------- 1. per-input cost (vB)
def p2tr_tx_vsize(witness_bytes, extra_inputs=0):
    """1-in-2-out P2TR-style tx: exact byte accounting.
    base: nVersion 4 + in-count 1 + out-count 1 + locktime 4 = 10
    input: 32+4+1+0+4 = 41 (+41 per extra input)
    outputs: (8+1+34)*2 = 86
    witness: stack-count 1 + compact-size(len) + item bytes
    """
    compact = 1 if witness_bytes < 253 else 3
    base = 10 + 41 * (1 + extra_inputs) + 86
    witness = 1 + compact + witness_bytes + extra_inputs * (3 + witness_bytes)
    total = base + witness
    weight = 3 * base + total
    return math.ceil(weight / 4), weight

vs_base, w_base = p2tr_tx_vsize(66)                    # 65B sig + 1
vs_ecyc, w_ecyc = p2tr_tx_vsize(WITNESS)
say("")
say("== 1. per-input migration cost (exact vB accounting) ==")
say(f"1-in-2-out tx, P2TR key-path today: {vs_base} vB (weight {w_base:,})")
say(f"             with ECyc-SIS witness: {vs_ecyc:,} vB (weight {w_ecyc:,})  "
    f"-> {vs_ecyc/vs_base:.1f}x")
for name, rate in (("p10", FEE_P10), ("median", FEE_MED), ("p90", FEE_P90)):
    sats = vs_ecyc * rate
    say(f"  fee @ {name:6s} {rate:5.2f} sat/vB: {sats:,.0f} sats = ${sats/BTC*PRICE:,.2f}")

# ------------------------------------------- 2. block capacity + migration
in_weight = w_ecyc  # one 1-in-2-out migration tx ~ one input migration
inputs_per_block = MAX_WEIGHT // in_weight
per_day = inputs_per_block * BLOCKS_PER_DAY
say("")
say("== 2. block capacity and the 90%-value-in-days model (panel 09:25) ==")
say(f"per-input marginal weight ~ {in_weight:,} -> {inputs_per_block} input-migrations/block")
say(f"throughput ceiling: {per_day:,} input-migrations/day "
    f"({per_day*WITNESS/1e6:.1f} MB witness data/day)")
avg_utxo_btc = SUPPLY / UTXOS
target_btc = 0.9 * SUPPLY
say(f"90% of value = {target_btc:,.0f} BTC; UTXO count {UTXOS:,.0f} "
    f"(avg {avg_utxo_btc:.4f} BTC = ${avg_utxo_btc*PRICE:,.0f})")
say("scenario A — uniform UTXO sizes (every UTXO carries avg value):")
daysA = target_btc / (avg_utxo_btc * per_day)
say(f"  {target_btc/avg_utxo_btc:,.0f} input-migrations needed -> "
    f"{per_day:,}/day -> {daysA:,.0f} days = {daysA/365.25:.1f} years")
say("scenario B — whale-concentrated (90% of value in UTXOs averaging X):")
for x_btc in (1, 10, 100, 500):
    days = target_btc / (x_btc * per_day)
    say(f"  avg X = {x_btc:>5,.0f} BTC/input (${x_btc*PRICE/1e6:,.1f}M): "
        f"{days:,.1f} days")
days2 = 2.0
x_needed = target_btc / (days2 * per_day)
say(f"  '90% in a couple of days' requires migrated inputs averaging "
    f"{x_needed:,.0f} BTC (~${x_needed*PRICE/1e6:,.1f}M each)")
say(f"  -> the claim holds only under extreme value concentration; at the")
say(f"     UTXO-set average it is a {daysA/365.25:.0f}-year process at full blockspace.")

# --------------------------------------- 3. 'bigger blocks' framing (32:09)
say("")
say("== 3. witness-size classes: inputs per 4M-weight block (panel 32:09) ==")
for name, wb in (("today P2TR (66 B)", 66),
                 ("compact hash-based class (1 KB)", 1024),
                 ("mid hash-based class (8 KB)", 8192),
                 ("ECyc-SIS v3 (12.4 KB)", WITNESS)):
    vs, wt = p2tr_tx_vsize(wb)
    say(f"  {name:34s}: {MAX_WEIGHT//wt:>6,} inputs/block "
        f"({vs:,} vB/tx)")

# ------------------------------------------------- 4. node verify cost
say("")
say("== 4. node verification cost (measured port; panel roadmap 'testing') ==")
ecyc_block_s = inputs_per_block * VERIFY_US / 1e6
txs_today = TB["tx_count"]
ecdsa_block_s = txs_today * ECDSA_US / 1e6
say(f"live tip block: {txs_today} txs -> {ecdsa_block_s:.2f} s to verify "
    f"with openssl-class ECDSA ({ECDSA_US:.0f} us)")
say(f"all-ECyc block: {inputs_per_block} inputs -> {ecyc_block_s:.2f} s "
    f"single-threaded ({VERIFY_US:.0f} us/input)")
say(f"-> per-BLOCK verify cost is roughly invariant (~{ecyc_block_s:.2f} s): the")
say(f"   4M-weight cap bounds byte throughput; cost shifts from per-tx")
say(f"   ({ECDSA_US:.0f} us) to per-input ({VERIFY_US:.0f} us, {VERIFY_US/ECDSA_US:.1f}x)")
say(f"mempool worst case at live peak ({snap['blockchair']['mempool_transactions']:,} tx): "
    f"if all were ECyc inputs:")
say(f"   {snap['blockchair']['mempool_transactions']*VERIFY_US/1e6:,.0f} s single-threaded "
    f"(script-verify queues parallelize; the weight cap bounds steady state)")
say(f"proposed BIP budget: 1,500 ECyc verifies/block = "
    f"{1500*VERIFY_US/1e6:.1f} s/block worst case")

# --------------------------------------------- 5. rate limit (panel 53:38)
say("")
say("== 5. exposed-coin rate limits (panel 53:38, 39:14) — SCENARIO inputs ==")
say("exposed-supply scenarios (panel-framed, not measured):")
say("  E1 = 2,000,000 BTC (Satoshi-era + known P2PK, commonly cited order)")
say("  E2 = 4,700,000 BTC (~25% of supply, all key-exposed classes)")
for E in (2_000_000, 4_700_000):
    say(f"  exposed E = {E:,} BTC:")
    for L in (10_000, 50_000, 100_000, 500_000):
        days = E / L
        say(f"    limit {L:>7,} BTC/day -> clears in {days:,.0f} days "
            f"({days/365.25:.1f} yr)")
    cap_day = inputs_per_block * BLOCKS_PER_DAY * avg_utxo_btc * 10  # top-decile value scenario
say("  throughput cross-check: at full blockspace the chain moves at most")
say(f"  {inputs_per_block*BLOCKS_PER_DAY:,} inputs/day; limits below "
    f"{inputs_per_block*BLOCKS_PER_DAY*100:,.0f} BTC/day only bind if the")
say("  average exposed input exceeds ~100 BTC (true for Satoshi-era UTXOs).")

# ------------------------------------------------- 6. fee market exposure
say("")
say("== 6. total fee exposure of a full migration (scenario A) ==")
cost_med = vs_ecyc * FEE_MED / BTC * PRICE
say(f"per-input fee at median: ${cost_med:,.2f}; full-set migration of "
    f"{UTXOS:,.0f} UTXOs:")
say(f"  ${UTXOS*cost_med/1e9:,.2f}B at today's live median fee rate")
say(f"  ${UTXOS*vs_ecyc*FEE_P90/BTC*PRICE/1e9:,.2f}B at p90 rate")

text = "\n".join(out) + "\n"
dest = LOGS / "btc-port-measurements.txt"
dest.write_text(text)
print(text)
print(f"written: {dest}")
