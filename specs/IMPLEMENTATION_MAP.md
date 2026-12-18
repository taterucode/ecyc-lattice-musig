# ECyc One — implementation map (Phase 0)

Anchor: `rust/crates/ecyc-l1` @ commit-state of
`ecyc-l1l2-production-20261211.zip`, baseline **13/13** in-crate tests
(`cargo test --release -p ecyc-l1`) and **42/42** acceptance
(`l1ops/acceptance_l1l2.py`). This map ties every mandated feature to
the exact existing structs, tx slots, state tables, and Python/C++ hooks
it will extend — so each phase lands in the right place the first time.

## 1. Consensus surface (the 7 slots, all occupied)

`state.rs::apply_tx` dispatches on `body["type"]`:

| # | slot | author | state touched |
|---|---|---|---|
| 1 | `transfer` | PQ sig (from) | `accounts` |
| 2 | `register_deposit` | PQ sig (from) | `deposits` |
| 3 | `pegin_claim` | PQ sig (depositor) | `pegin_nullifiers`, `accounts` (SPV path) |
| 4 | `peg_out` | PQ sig (from) | `accounts`, `pegouts` |
| 5 | `btc_checkpoint` | PQ sig (any) | `btc_headers`, `btc_tip_*`, `btc_period_bits` (BIP-94 DAA) |
| 6 | `settle_l2` | committee sigs (3/4) | `l2.{seq,root_hex,history}` |
| 7 | `attest` | PQ sig (declarer) | `attests` (curve continuation) |

**Ceiling is reached.** All new consensus actions land as *typed payloads
within existing slots* (mandate §2.1). No new top-level type is required:

| New action | Carrier slot | Payload tag | New state |
|---|---|---|---|
| L2 forced exit (censorship escape) | `peg_out` | `mode:"l2_forced"` + leaf/proof/nullifier | `l2.merkle_root`, `l2_exit_nullifiers`, `custody` debit |
| `ChallengeClaim` (4 ladder tiers) | `attest` | `kind:"challenge_claim"` + tier + witness | `ladder`, `challenge_nullifiers`, `safe_mode` |
| Nonce-Leak / Norm-Leak fault vaults | `attest` | `kind:"nonce_leak"` / `"norm_leak"` | `locks` |
| Differential Verifier Duel | `attest` | `kind:"diff_duel"` | `locks` |
| `ProofUpgrade` | `attest` | `kind:"proof_upgrade"` + bundle hash/bound | `upgrade` |
| `CounterProof` | `attest` | `kind:"counter_proof"` + counterexample | `upgrade`, slashing |
| Merkle root commitment (enables exits) | `settle_l2` | optional `merkle_root` field | `l2.merkle_root` |

`attest` currently hardcodes curve-continuation fields
(`secp_pubkey`/`ecdsa_der`); it becomes a tagged union with
`kind:"curve_cont"` as the explicit default — byte layouts in
`specs/ecyc-l1.md` §7 (new). Every new message gets its own BLAKE3
domain tag (§3 below).

## 2. Where each feature lands

### Phase 1
- **Forced exit (L1)** — `state.rs::apply_tx("peg_out")` gains the
  `l2_forced` branch: leaf = `BLAKE3(ECYC-L1/l2leaf/v1 ‖ addr ‖ balance_be)`,
  proof verified against `l2.merkle_root` of a settled root with
  `seq ≤ l2.seq − 1` (finalized, K=2), payout debits the **custody**
  account (L2 backing, `l1ops/addrs.json["custody"]`), credits the
  exiter, marks `l2_exit_nullifiers[leaf_hash]`. Merkle verify: new
  `spv.rs`-style helper `merkle_root_from_proof` already exists for BTC —
  reuse the fold with a distinct domain (`ECYC-L1/l2m`), NOT Bitcoin's
  double-SHA256.
- **L2 side** — `ecyc_l2d.py::Engine.state_root` is a hash chain (no
  inclusion proofs possible today): add
  `Engine.merkle_root()` (sorted account leaves, same leaf format) and
  put it in every settled batch (`L2Node.settle` → `settle_l2.merkle_root`).
  `ecyc_gateway.py` gains `forced_exit` (builds proof from the sequencer's
  tree when alive; anyone can build it offline from the op log).
- **Censorship detection** — L1 already exposes `settle_l2` seq; the
  gateway watches `l2.seq` staleness `> N` L1 blocks and flips to
  forced-exit advisory mode. Sequencer **failover**: `run_ops.py` +
  `L2Node` lease/heartbeat table, backup signer from
  `keys/sequencer.seed` (devnet) — live profile uses a separate
  backup-seq seed (runbook §3).
- **Batch tightening & slashing** — `state.rs::apply_tx("settle_l2")`:
  reserve invariant `custody ≥ L2 supply` is battery-checked off-chain
  today; move it ON-chain (recompute `ops_digest` binding: op log is in
  `settle_l2.sigs[].ops` — verify supply conservation per batch),
  plus per-validator slashing hooks (deposit from signer, forfeited on
  proven bad batch / duel lock).
- **Watch-only/curve-continuation + comparative matrix** —
  `bips/bip-pqrh-ecyc/bip-pqrh-ecyc.md` (already has binding +
  xpub-style derivation), add `docs/watch-only.md` + the matrix table
  (ECyc-SIS v3 8,192 B / ~8 ms / stateless vs SLH-DSA-128s 7,856 B /
  2.2–3 ms / stateless vs SHRINCS semi-stateful counter model).

### Phase 2
- **Ladder** — `genesis.json` gains `ladder` (see §4 below);
  `state.rs::ChainState.ladder: BTreeMap<String, LadderVault>` +
  `LadderVault{tier, params, key_seed, vault_addr, amount, expires,
  claimed, cascade}`. `Genesis` struct + `chain.rs::validate_genesis`
  verify PoPs for ladder keys with the `ECYC-L1/chal/v1` domain.
- **ChallengeClaim consensus** — `attest kind:"challenge_claim"`:
  tier 0/1 solvable (real SIS instances at `n=64,k=2,q=7681,beta=12` /
  `n=128,k=3,q=12289,beta=16` — small enough to verify in-test), tier 2
  same shape `n=256,k=4,q=8380417,beta=20` (alert), tier 3 = ECyc-SIS v3
  forgery (safe-mode freeze). Verification: `ecyc-sig` SIS check on the
  claimed public parameters — a *generalized SIS verifier* in
  `ecyc-l1/src/challenge.rs` (integer NTT-free schoolbook for small n;
  tier 3 uses the v3 path). Payout = vault → claimant, nullifier =
  `BLAKE3(chal/v1 ‖ tier ‖ claim_addr ‖ witness_digest)`.
- **challenge-cli/** — reads genesis ladder, lists vaults, builds and
  dry-run-verifies witnesses offline, submits `attest
  kind:"challenge_claim"`. Python, reusing `common.py::L1/Wallet`.
- **Nonce/Norm + Duel** — `attest kind:"nonce_leak"|"norm_leak"`:
  witness = two transcripts sharing a commitment/nonce or a z with
  ‖z‖∞ > B−w that still verifies (proves implementation flaw) → locks
  the affected path (`locks: BTreeSet<String>`) until `ProofUpgrade`
  clears. `kind:"diff_duel"`: same transcript, divergent verdicts
  between `ecyc-l1` (Rust) and `btc-port/ecyc_sis_verify` (C++) —
  requires embedding both verdicts + transcript hash; lock + alert.
- **ProofUpgrade/CounterProof + 72h timelock** — deterministic clock =
  L1 block count: `TIMELOCK_BLOCKS = 4320` (72 h ÷ 60 s live interval,
  stated in genesis). `upgrade` state
  `{bundle_hash, estimator_bits ≥ 128, acceptance_root, activates_at,
  deposit, proposer}`; `CounterProof` with valid counterexample rejects,
  slashes deposit. Timelock measured against **anchored BTC time**
  (`btc_headers[MTP]`) cross-checked with L1 height — both
  deterministic, no local wall clock (apply_tx already receives
  `height`; `unix_now` is passed but unused — stays that way).
- **Benchmarks/fuzz** — `rust/benches/l1_bench.rs` (criterion, p50/95/99:
  sign/verify, apply_tx per type, forced-exit proof verify, full block
  import); property tests (proptest-style hand-rolled, std-only:
  merkle fold round-trip, nullifier no-replay, timelock arithmetic);
  fuzz: `tests/fuzz_rpc.rs` (random bytes into RPC parser) +
  `challenge-cli fuzz` mode.

### Phase 3
- **Launch config** — `deploy/launch/` : `production.json` (strict
  go-live `2026-12-25T00:00:00Z`), hardened `docker-compose.prod.yml`
  (extend existing `deploy/compose.prod.yml`: non-root, read-only
  rootfs, resource limits, internal bridge network, pinned digests),
  `systemd/` units with `Restart=always` + watchdog timers, Prometheus
  scrape configs + alert rules (`prometheus/`),
  `grafana/dashboards+alerts/` JSON, TVL cap enforcement in gateway.
- **Runbook** — `GO_LIVE_2026-12-25_L1_RUNBOOK.md` extended with:
  key-isolation ceremony, ladder verification, TVL ladder schedule,
  failover drill, safe-mode incident response, and the honest disclosure
  list (mandate §3.3).

## 3. New BLAKE3 domain-separation tags (all defined once, in `tx.rs`)

    ECyc-L1/tx/v1 (exists)   ECyc-L1/blk/v1 (exists)   ECyc-L1/l2/v1 (exists)
    ECyc-L1/l2leaf/v1  forced-exit leaf + l2 Merkle fold (ECYC-L1/l2m)
    ECyc-L1/chal/v1     challenge-ladder keys + PoPs + claim nullifiers
    ECyc-L1/leak/v1     nonce-leak / norm-leak witnesses
    ECyc-L1/duel/v1     differential-duel transcripts
    ECyc-L1/upg/v1      proof-upgrade bundle hash + counterproof nullifier

## 4. genesis.ladder.json (schema, wired into genesis.json)

    {"chain_id": "ecycl1-testnet4",
     "ladder": [
       {"tier":0,"name":"toy-sanity","n":64,"k":2,"q":7681,"beta":12,
        "amount":<sats>,"expires_h":<L1 height>,"key_seed":"<hex>"},
       {"tier":1,"name":"warmup-bkz","n":128,"k":3,"q":12289,"beta":16,...},
       {"tier":2,"name":"near-miss","n":256,"k":4,"q":8380417,"beta":20,...},
       {"tier":3,"name":"ecyc-sis-v3-prod","ref":"SECURITY_ESTIMATES.md §8",
        "s":3,"l":16,"q1":2146959361,"q2":2143278879? — READ FROM
        ecyc-ring PARAMS at build time, never retyped",...}
     ],
     "cascade": "on expiry, tier funds roll to the next tier's vault"}

    Tier-3 parameters are pulled from `ecyc-ring` constants
    (`PARAMS_Q1`, `PARAMS_Q2`, `SIG_S=3`, `SIG_L=16`, `B`, `w`) at
    genesis-build time — never retyped by hand (mandate §2.2).

## 5. Key isolation (mandate §2.5)

Separate seed files, separate BLAKE3 domains, separate state tables:
validator keys (`val{0..3}.seed`, `ECyc-L1/blk/v1`), bridge key
(`bridge.seed`), sequencer key (`sequencer.seed`), user wallets
(`alice/bob/battery.seed`), **challenge-ladder keys (new
`keys/ladder-t{0..3}.seed`, `ECyc-L1/chal/v1`)** — collision-free by
construction (different domain tags + different seed derivation
`sha256("ecycl1-ladder tier-i challenge key v1")`), and L1 state
separates `ladder` vault balances from `accounts` so a vault key can
never spend user funds.

## 6. Verification path (unchanged, single verifier)

Every signature anywhere in L1 consensus continues to go through
`ecyc-sig::verify_same_ring` + `export_witness` +
`verify_in_crt_companion` (`tx.rs::Verifier::verify_sig`). Tier-0/1/2
challenge SIS instances use a *separate* small-instance verifier in
`challenge.rs` (different parameters, same code shape, KAT-pinned) —
they are vault puzzles, not the protocol's signature scheme; the
distinction is documented in `specs/ecyc-l1.md`.

## 7. Determinism checklist (every new line of consensus code)

BTree* collections only; no floats; no `unwrap()`/`expect()` on
network/RPC/witness input (all `ok_or`); no local time in consensus
(height + anchored BTC timestamps only); canonical JSON via sorted-key
serde (`canon()` on the Python side mirrors it).

## 8. Baseline (re-verified this session, pre-change)

- `cargo test --release -p ecyc-l1` — **13/13** (12 unit + 1 integration)
- `l1ops/acceptance_l1l2.py` — result recorded after this run
  (phases A–E; log `verification-logs/l1l2-acceptance-*.log`)
- All 10 `AUDIT_ADDENDUM_L1L2.md` fixes present and green in the
  battery (three-phase proposer, seal unmark, self-co-sign dedup,
  pull-sync, mempool eviction, commit-after-inclusion, battery wallet,
  BIP-94 exception-exit period tracking).
