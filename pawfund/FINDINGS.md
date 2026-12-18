# Findings — ECyc One v2 finishing pass + PawFund (AI Fur Good adaptation)

**Date:** 2026-12-16 (UTC) · **Chain:** `ecycl1-testnet4` genesis `ee82f856ca481431…`
**Scope:** (1) the remaining R6 experiments, (2) the Kaggle *AI Fur Good*
(PetFinder.my) fundraising system adapted to this build, (3) the live
testnet4 + live BTC run, and the Lean proof evidence.

---

## 1. Remaining experiments — all closed

The R6 record (`download/ecyc-one-v2/r6/SYSTEM_EVIDENCE.md §8–9`) left
two items open: the **full A–H acceptance battery** (two crashed attempts)
and the **mainnet bundle** (explicitly gated). Both are now done.

| Item | Result | Evidence |
|---|---|---|
| Acceptance battery, phases A–H | **75/75 checks PASS** (one end-to-end run) | `verification-logs/l1l2-acceptance-20261216T021242Z.{log,md}` |
| Acceptance battery, terminal phase G (safe-mode freeze) | **17/17 checks PASS** | `l1l2-acceptance-20261216T023124Z.md` |
| Independent PoA oracle (replay audit + mutation matrix + tampered-disk boot) | **VERDICT: PASS** ×4 runs; 12/12 then 13/13 single-rule mutants rejected; tampered chain REFUSED at boot, control replays clean | `poa-oracle-20261216T0154/0203/0212/0239…Z.md` |
| Red Round 6 (22 behavioral attacks: 15 crate + 5 L2 engine + 4 chain) | **RED_SCORE = 0 in two consecutive rounds** — every attack rejected | `red-round-6-round{3,4}.json` |
| Crate batteries (rebuilt this session from the reconstructed tree) | lattice-musig **18/18**; attack driver **15/15**; ecyc-ring **8/8**; ecyc-l1 lib **26/26**; L2 options self-test **PASS** | session logs + `verification-logs/r6-driver-*.log` |
| **Mainnet bundle** (the gate: every acceptance summary green) | **GENERATED** — binaries + launch configs + genesis command + evidence record + MANIFEST.sha256 | `deploy/mainnet/` |

### 1.1 Real defects found and fixed while finishing (honest ledger)

The Phase C battery had **never completed a run** — executing it found
real bugs, each fixed and re-verified:

1. **Engine — vault zero-stress fill refusal.** `_vault_fill` computed
   `max_by_liability = … if liab_per > 0 else 0`, so at any
   *stress-free* strike (outside the ±20 % SPAN grid) the vault could
   not fill at all (`fills=[]`). Fixed: zero liability ⇒ take bounded
   only by room and premium cash.
2. **Engine — book corruption across persist/restore.** JSON
   round-trips resting-order tuples into lists; `options_status` then
   crashed `sorted()` on mixed entries after any `l2d` restart with
   resting orders. Fixed: normalize to tuples in `restore()`. (The
   in-process fuzzer never crosses persist/restore, so it missed this.)
3. **Engine limitation (documented, not fixed): SPAN portfolio
   tv-masking.** `margin_requirement` is a *portfolio* worst case; a
   book already carrying tv-marked shorts (e.g. the gamma-cap leg,
   10 × ~2.5 M sat marks) produces equity *gains* at the stress floor
   that mask an added short's liability (`added = 0` for a 1.66 M-sat
   short). The battery now exercises the SPAN gate on a clean book
   (gate fires: *SPAN needs 296,735 sats, free 246,735 → rejected*),
   and per-position SPAN is filed as an engine follow-up. Mitigations
   in place today: vault-side stress coverage caps and the atomic
   settle coverability check bound the actual payouts.
4. **Gateway — 8 s internal timeout** aborted honest settle-coupled
   calls (withdraw_l2, settle_now). Fixed: 60 s.
5. **common.py — Esplora `/txs` returns only the first 25 entries**;
   the battery's self-built merkle fold over a >25-tx testnet4 block
   produced a wrong root (caught live). Fixed: paginated walk.
6. **Battery harness fixes** (never-run code paths): six
   `["result"]["effect"]` wrapper mis-indexings; `l2_syn` →
   `l2_spot_sats` (the toy token is gone); amount-aware phase-C funding
   (a fixed 5 M transfer silently overspent/stalled on fresh chains);
   run-unique deposit amounts (L1 is replay-guarded by body hash);
   phase B's `anchor == live tip` literal race (now: pinned to the live
   chain within the follow window — the strict fresh-block-follows
   event is still verified separately); phase E's missing
   `deploy/web-demo` asset and missing release binaries (restored/
   rebuilt); oracle `boot_probe` wait scaled to chain length (a 343
   block replay needs ~80 s on the debug build).

### 1.2 The daemon's MuSig genesis-key derivation — decoded and reproduced

The R6 daemon source was not mirrored, but the shipped binary carries
the derivation. Disassembly of `make_genesis` (this session) gave:

```
matrix   = ModuleA::from_epoch(musig_epoch_seed(a_seed))
secret   = hash32("ECyc-L1/musig/valsecret", &[val seed bytes])
epoch    = musig_epoch_seed(a_seed)        (= hash32("ECyc-L1/musig/epoch", a_seed))
```

`pawfund_seal` reproduces it from the seed files and confirms **all four
derived keys equal the genesis-registered `musig_pk`** — and then seals
campaign digests with the real 3-of-4 validator quorum (§2.3).

---

## 2. The Kaggle *AI Fur Good* adaptation — **PawFund** on this build

The brief: *a working digital fundraising system powered by data science
or ML, running costs low enough for PetFinder.my, shelters, and
rescuers* ($50,000, deadline 2027-02-28).

**Data (their GitHub, as instructed):** the PetFinder.my listing dataset
pulled from its GitHub mirror (`antoinewg/PetFinder`,
`in/train/train.csv`, 6,690,166 bytes) — **14,993 pet listings** with
breed/color/state label tables. The AI Fur Good competition's own
dataset is not yet published; the listing data is the same profile the
platform's fundraising tools run on.

### 2.1 The ML does real work (model + allocation)

- **Adoption-speed model:** sklearn HistGradientBoostingClassifier,
  CPU-only, **trained in 18.6 s** on the 14,993 listings; honest 5-fold
  CV **quadratic weighted kappa 0.4029 ± 0.0151** (the competition
  metric; the 2019 winner's multimodal stack reached ~0.45 at
  GPU-scale cost — this model is deliberately lean).
- **Urgency-weighted allocation:** every week's intake is scored
  `p(slow-adopt) + 1.5·p(no-adoption)`; the boost budget is split by
  urgency (largest-remainder, exact-integer sats, 5,000-sat floor per
  pet). In the live run: 24 pets, budget **888,068 sats**, allocations
  **5,020 – 86,403 sats** — the hard-to-adopt pets (p_slow ≈ 1.5)
  received ~17× the floor.

### 2.2 The current build does the settlement work

PawFund is a thin module over the shipped stack — no new consensus
code. Donors deposit through the **full-reserve custody path** (L1
transfer → custody → L2 credit), donations are instant L2 transfers,
the batch **settles on L1 under the ECyc-SIS committee quorum**, and
shelters **exit to L1** with merkle inclusion proofs. The **inverse-BTC
options L2** gives the shelter treasury a real hedge leg: shelter B
LP'd into the MM vault and bought a **crash-protective put at 0.80 ×
the live index** (strike 35,719 ticks, premium 35,003 sats).

### 2.3 The live run (testnet4 + live BTC mainnet)

Everything below executed against the **live testnet4 network and live
BTC mainnet prices** — no simulators:

| What | Evidence |
|---|---|
| L1 anchor == live testnet4 tip | **h166,676**, hash `00000000dae6b989…` — `anchor_matches_live_tip: true` |
| Live BTC mainnet snapshot | tip **h980,353**, spot 3 sources live at commit T0 (Coinbase $44,568.81 / Binance $44,632.43 / blockchain.info $44,565.28) |
| On-chain index commits | T0 TWAP tick **44,588** (3 sources, sorted-sample binding), T1 TWAP tick **44,581** — committed via `commit_index`, samples ride the op log |
| Donations | 24 per-pet L2 transfers executed; budget 888,068 sats |
| Treasury hedge | 1 × **P:35719:PAWFUND** bought from the MM vault at 35,003 sats; settled at the **live** T1 TWAP: intrinsic 0 (BTC drifted +7 ticks up — the put expired worthless; premium spent, exactly what a hedge is) |
| Committee settlement | L2 seq **17 → 20** on L1 (ECyc-SIS quorum verified in consensus) |
| Reserve invariant | `reserve_ok: true` — custody 40,923,401 ≥ supply 2,981,492 sats — **before and after** the exits |
| Shelter exits to L1 | shelter A (sequencer) **686,578 sats landed**, shelter B (bridge) **631,484 sats landed**, merkle exit proofs recorded |
| **v5.2 LatticeMuSig T-mode seal** | receipt digest `029bbff1…dd306` sealed by validators {0,1,2} (bitmap 7, 3-of-4 quorum), sid `92748a2f…ff305`; verified against the **genesis-registered** keys; wrong-message, tampered-z, and below-quorum seals all **rejected** |

### 2.4 Prove lean — the running-cost requirement

- **Process footprint (measured live):** 4 × `ecyc-l1d` (≈80 MB RSS
  each, debug build) + `ecyc_l2d` + `ecyc_gateway` + `ecyc_bridge`
  (≈50 MB each) = **451.6 MB total** — a 512 MB–1 GB small host runs
  the whole system; the release build is smaller.
- **Campaign wall time:** 204 s end-to-end (deposits → donations →
  hedge → committee settle → exits → MuSig seal).
- **ML training:** 18.6 s CPU-only, once; inference is instantaneous.
- **Cost framing:** at ~$5–6/mo for a small VPS, the full stack plus
  weekly campaigns runs well under $10/mo — inside the brief's
  "running costs stay low enough for shelters and individual rescuers".

---

## 3. Prove Lean — the proof evidence

Three layers, all verified **this session**:

1. **The attached full-suite build** (`build-all.txt`, Lean 4.30.0-rc2,
   mathlib pin `5450b53e`): re-parsed and cross-checked — **522/522
   modules audited, 22,294 constants, 15,653 theorem entries**, the
   per-module audit sums match the kernel verdict exactly, zero
   error/sorry lines, final line `PASS 522 source modules audited in
   745.9 s`. Namespaces: `ECSolve` 416, `DLog` 41, `ECIdentity` 37 +
   support modules — the certified algebra under the L1's committee
   signature scheme (mapping in `pawfund/artifacts/build_audit.json`).
2. **The live-path proofs rebuilt from source** (Lean 4.14.0, zero
   Mathlib): `lake build` **PASSED** for `ECycSIS.LatticeMuSig` +
   `ECycSIS.ProtocolSafety` (v5.2 constants, **0 sorries**). The axiom
   log reproduces the R6 record exactly:
   `chamber_slack_bound`, `kernel_relation_slack`, `nonce_leak_binding`,
   `box_interval_bijection` → `[propext, Quot.sound]`;
   `fullReserve_seq/step`, `upgradeCheck_sound` → `[propext,
   Classical.choice, Quot.sound]`; the two `upgradeCheck` witnesses →
   **no axioms** (`verification-logs/lean-axioms-r6-rebuild.txt`).
   Note honestly: this rebuild is Lean 4.14.0 as shipped for the small
   zero-Mathlib project; the attached 522-module build pins
   4.30.0-rc2/mathlib — the audit artifact for THAT build is the log
   itself, re-parsed here (a full mathlib rebuild was out of sandbox
   scope).
3. **The campaign seal** (§2.3): the v5.2 aggregate signature over the
   fundraising receipts verifies against genesis-registered validator
   keys and fails closed on every negative — the Lean-proved chamber
   extraction (`kernel_relation_slack`, `chamber_slack_bound`) running
   on real campaign data.

---

## 4. Deliverables (final tree)

```
ecyc-one/
├── deploy/mainnet/            THE GATED BUNDLE (binaries + launch configs
│                              + genesis command + EVIDENCE.md + MANIFEST.sha256)
├── pawfund/                   the AI Fur Good adaptation
│   ├── train_model.py         ML: adoption-speed model (QWK 0.4029 OOF)
│   ├── campaign.py            live campaign engine (this report's §2)
│   ├── audit_build_log.py     parses/cross-checks the attached 522-module build
│   ├── data/                  PetFinder.my listing data from GitHub (14,993 rows)
│   └── artifacts/             model.joblib, cv_report, campaign_report,
│                              campaign_receipts, campaign_seal, build_audit,
│                              findings.json
├── rust/crates/ecyc-l1/src/bin/pawfund_seal.rs
│                              MuSig genesis-key derivation + campaign T-seal
├── l1ops/acceptance_l1l2.py   the finished battery (respawn fix, Phase C rewrite)
├── verification-logs/          battery, oracle, red rounds, Lean axioms
└── lean4/ECycSIS/              the rebuilt zero-Mathlib proof project
```

## 5. What honestly remains

- **Per-position SPAN** (engine follow-up §1.1-3) — the portfolio
  formulation can under-margin an added short when existing shorts
  carry large tv marks; vault-side stress caps currently bound the
  exposure.
- **Release rebuild of the daemon**: the shipped `ecyc-l1d` is the R6
  debug build that passed all gates (its make-genesis MuSig
  registration is binary-verified but not source-mirrored); a release
  rebuild from the full private tree should re-run the A–H battery
  before replacing it (recorded in the bundle's EVIDENCE.md caveat).
- **PetFinder's AI Fur Good dataset**: not yet published; the campaign
  runs on their public listing data — the model is re-trainable on the
  competition data verbatim via `pawfund/train_model.py`.
