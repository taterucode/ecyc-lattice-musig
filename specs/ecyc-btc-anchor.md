# ECyc BTC anchor — Bitcoin testnet4 SPV in L1 consensus

**Status:** Draft · **Companion to:** `specs/ecyc-l1.md` · **Reference implementation:** `rust/crates/ecyc-l1/src/spv.rs` · **Ops:** `l1ops/ecyc_bridge.py` · **Tests:** spv.rs KATs + acceptance Phase B

> Same form factor as BIP-SHRINCS: formal types, exact rules, a state
> guide, security requirements, reference implementation pointers.

## 1. Abstract

Bitcoin settles onto the ECyc-L1-equivalent the way a light client
settles onto Bitcoin: headers only, PoW verified, nothing trusted from
the submitter. The bridge streams REAL testnet4 headers into
`btc_checkpoint` transactions; L1 consensus re-verifies linkage,
proof-of-work, and the BIP-94 difficulty rules. Peg-ins are full-raw-tx
SPV claims bound to user-registered scripts; peg-outs are L1-finalized
intents executed on Bitcoin by the bridge.

## 2. Formal types

```
nBits     = u32                      -- compact target, exp>0, exp<=34
U256      = u64[4]                   -- little-endian limbs
HeaderHex = hex160                   -- 80 raw bytes
Merkle    = [hex32]                  -- display-order siblings
```

## 3. Exact rules

* **decode(bits)**: `target = mant ‖ 8·(exp−3)` zero bits; `exp ∉ (0,34]` → reject.
* **PoW**: `sha256d(header) < target` (both compared as u256, LE); `target ≤ pow_limit`, where `pow_limit = decode(0x1d00ffff)`.
* **compress(t)**: top-3-byte mantissa; if bit 23 set, shift mantissa right one byte and increment the exponent — this is the pow-limit overflow rule that makes `compress(decode(0x1d00ffff)) = 0x1d00ffff` (naive compression yields 0x1c00ffff, a classically subtle bug; the KAT pins it).
* **linkage**: `new.prev = tip.hash` and height = tip.height + 1, always.
* **DAA (BIP-94 testnet4)**, in full:
  * off-boundary, steady: `bits = prev.bits`.
  * 20-minute exception (`new.time > prev.time + 1200`): `bits = 0x1d00ffff`.
  * **exception exit** (normal spacing after an exception block): `bits =` the period's tracked target; if the anchor bootstrapped from an exception-block checkpoint (target unknown), the first such block's bits are RECORDED as the period target and every later return must match it. (This case is live data, not theory: testnet4 raised its difficulty to 0x1901ccd7 amid pow-limit exception blocks on 2026-12-10 — the anchor stalled until the rule was fixed, then caught up the whole burst to the tip.)
  * boundary (`height mod 2016 = 0`): retarget from the FIRST block of the previous period, factor clamped to [1/4, 4x], result clamped to the pow limit; the boundary block's bits become the tracked period target.
  * bootstrap leniency: at a boundary whose period base is not anchored, only constant bits are accepted.
* **merkle fold**: leaf = txid internal order; sibling alternating by position bit; internal-order pair hashing with `sha256d(a‖b)`; final node reversed for display comparison.
* **peg-in claim**: txid recomputed from the raw tx (witness-stripped for segwit), output parsed in-consensus, `scriptPubKey` must equal the depositor's L1-registered script, one-time nullifier `P:<txid>:<vout>`.

## 4. State-management guide

* The anchor chain starts from the genesis checkpoint (fetched live at
  `--make-genesis`; the genesis PoP battery re-verifies it on every
  node boot).
* Headers are appended one at a time (tip+1 only): the bridge submits
  the next header when it appears; a missed push is recovered by the
  catch-up loop, never by out-of-order insertion.
* Peg-outs wait for L1 finality (K=2) before the bridge broadcasts on
  testnet4; the L1 records `executed` after the broadcast.

## 5. Security requirements

* No submitter trust: every field is recomputed (header hash, targets,
  txids, merkle roots, script match).
* Liveness of the anchor depends on one operator running the bridge
  (Phase 1); the rules themselves are permissionless — anyone can
  submit the next valid header.
* 20-minute-exception abuse is bounded by the pow limit; difficulty
  inflation beyond it is impossible by the `target ≤ pow_limit` check.

## 6. Live evidence (acceptance Phase B)

* The anchor followed a freshly mined REAL testnet4 block into L1
  consensus during the run (165862 → 165863, 2026-12-10 20:34Z).
* Fabricated headers rejected (linkage/PoW); re-anchored real headers
  rejected; out-of-order claims rejected.
* Our own merkle fold reproduced a REAL coinbase proof to the REAL
  header root (`95c8c919…`), and a real-datum claim was refused at the
  script-binding check — the deepest SPV path, executed on real
  Bitcoin data.
* Funds leg: no testnet4 faucet is reachable from the build sandbox
  (attempts recorded in the log: testnet-faucet.com 404, tbtc.ws
  timeout) and P2P egress (48444) is blocked, so the positive
  peg-in/peg-out broadcast loop could not be exercised with real
  coins from here; every code path ran against real headers, real
  coinbases and BIP-143 KATs (the doc's own P2WPKH vector).
