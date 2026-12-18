# ECyc-L1 network go-live runbook — 25 December 2026 (00:00:00 UTC)

**Network:** `ecycl1-testnet4` (Bitcoin-testnet4-anchored) · **Validator quorum:** 3 of 4 ECyc-SIS · **Social go-live:** 2026-12-25T00:00:00Z (embedded in the live-profile genesis and enforced by `strict_go_live`)

**What is already true (2026-12-11, this workspace):** the full stack
runs live — 4 validators producing quorum blocks (5 s dev profile),
the bridge anchoring the REAL testnet4 chain into L1 consensus, an L2
sequencer settling committee-attested batches on L1, and the ECyc One
gateway presenting all three layers as one network. The acceptance
battery (phases A–E, 40+ checks) runs green against the running
system. This runbook upgrades the same code to the LIVE profile on
the 25th.

---

## T-minus checklist (run in the days before)

1. **Hosts.** 4 validators on 4 independent hosts (different providers/
   regions, 1 vCPU / 512 MB each is enough: a validator's steady-state
   CPU is the PQ verify batch, ~10 ms/block). Plus 1 ops host for
   bridge + L2 sequencer + gateway.
2. **Toolchain.** Each host: `rustup` (any 2026 stable) or ship the
   release binaries directly (`rust/target/release/ecyc-l1d`,
   `ecyc-wallet` — static-friendly, std-only, no runtime deps beyond
   libc).
3. **Keys ceremony (validators).** On EACH validator host, generate
   the validator seed OFFLINE and never transmit it:
   `ecyc-wallet gen --out val<i>.seed` → transfer the seed file to the
   host owner out-of-band. The bootstrap operator only ever receives
   the resulting ADDRESS + PK + PoP for the genesis document.
4. **Bootstrap keys.** Peg-out authority (3 × ECyc-SIS seeds,
   `auth{0,1,2}.seed`) generated out-of-band, ONE PER AUTHORITY HOST —
   the 2-of-3 is wired: payout execution requires 2-of-3 approvals
   verified in the L1 consensus verifier, and the Bitcoin-side hot
   wallet is a 2-of-3 P2WSH (see § Peg-out authority ops). Bridge
   deposit-derivation key (secp256k1) via `ecyc-wallet gen`. Ops
   accounts (bridge L1 wallet, sequencer, custody) via
   `ecyc-wallet gen`.
5. **Checkpoint.** At genesis-build time, fetch the CURRENT testnet4
   tip (the genesis embeds height + hash + 80-byte header; consensus
   re-verifies it at every node boot).

## Genesis (the launch document)

Run ONCE, on the bootstrap host, with the live profile:

    ecyc-l1d --make-genesis genesis-live.json \
      --chain ecycl1-testnet4 \
      --validators 4 \
      --val-seeds <dir-with-the-4-seed-CEREMONY-notes>   # or pass PKs via the kit \
      --rpc-urls v0.example:19701,v1.example:19701,v2.example:19701,v3.example:19701 \
      --profile live \
      --go-live 2026-12-25T00:00:00Z \
      --checkpoint-height <live-testnet4-tip> \
      --checkpoint-hash <hash> --checkpoint-header <160-hex> \
      --custody-addr <custody-addr-from-keys-ceremony> \
      --deposit-sats 1000000 \
      --ladder deploy/launch/genesis.ladder.live.json \
      --pegout-authority-keys <dir-with-auth{0,1,2}.seed> \
      --pegout-quorum 2

F-1 fix (params second-reader pass): the earlier command omitted
`--custody-addr` / `--deposit-sats` / `--ladder` / the peg-out authority
flags — a genesis built exactly as previously documented would have
had NO reserve invariant, NO forced exits, NO challenge ladder, and
fail-closed payouts with no keys to open them. Never build a genesis
from memory; `bootstrap_devnet.py` is this command's tested mirror and
`verify_genesis` at every node boot is the backstop.

Live profile = 60 s blocks, K=3 finality (3 minutes to settlement
finality), quorum 3, max 128 txs/block, 500 sat burned fee, and
`strict_go_live: true` — **no block with timestamp before 00:00:00Z
2026-12-25 can be produced or imported.** The go-live date is a
consensus rule on the live profile, not a social post. (K was
mis-documented as 2 here and in specs/ecyc-l1.md §2.5; the code and
`deploy/launch/production.json` have always shipped 3 — F-2.)

Distribute `genesis-live.json` to all 5 hosts; every node verifies it
on boot (PoPs of every validator, the BTC checkpoint header's PoW,
and recomputes the genesis hash — recorded in each node's log).

## Validator launch (each of the 4 hosts, 2026-12-25)

    ./ecyc-l1d --genesis genesis-live.json \
      --listen 0.0.0.0:19701 \
      --val-id <i> --val-seed-file val<i>.seed \
      --data-dir /var/lib/ecycl1 \
      --peers <all-four-validator-rpc-urls>

(Optionally behind the included systemd unit
`deploy/ecyc-l1.service`.) Health: `GET :19701/health` →
`chain ecycl1-testnet4`, `go_live_unix 1798156800`,
`strict_go_live true`. Prometheus: `GET :19701/metrics`.

## Ops host (bridge + L2 + gateway)

    python3 l1ops/ecyc_bridge.py     # anchors testnet4 → L1, watches deposits, executes peg-outs
    python3 l1ops/ecyc_l2d.py        # L2 sequencer (committee-attested batches → L1)
    python3 l1ops/ecyc_gateway.py    # ECyc One surface :19999 (dashboard + one JSON-RPC)

(Run under the provided supervisor pattern from `run_ops.py`, or
systemd equivalents.)

## Launch-day verification (00:00 UTC → 00:10 UTC)

1. 00:00:00Z — first eligible block timestamp. Watch the first
   proposer seal; confirm `height: 1` and 3+ distinct validator
   signatures in `get_block 1`.
2. `curl :19701/health` on each validator: identical genesis hash,
   identical tip.
3. Bridge: the first REAL testnet4 block after go-live must appear as
   a `btc_checkpoint` in an L1 block within ~2 minutes of its network
   appearance (the acceptance battery proved this live at diff-1
   cadence).
4. L2: submit a canary deposit + transfer + swap batch; confirm
   `settle_l2` with 3+ committee sigs lands; reserve invariant true.
5. Gateway dashboard: three layers reporting; post the URL.
6. Run `python3 l1ops/acceptance_l1l2.py` against the LIVE network
   and archive the log to `verification-logs/` (skip the
   restart-persistence check on the live validators, or accept the
   ~10 s node blip on one validator).
7. Run `python3 l1ops/poa_oracle.py` (audit + mutation + tampered-replay
   differential) against the live chain and archive the report — the
   independent rule-check is part of launch evidence now.
8. Day-1 (funded): run the btc-port fuzz campaign
   (`btc-port/fuzz/run_campaign.sh 300`) on the launch host and archive
   `verification-logs/afl-campaign-*.md`; confirm `saved_crashes: 0`.
9. Announce with: genesis hash, validator addresses, explorer URL,
   the honest limits paragraph from `specs/ecyc-l1.md` §4.

## Operational rules (from the spec suite, enforced by habit)

* The L1 refuses everything outside its seven tx types — by design;
  new settlement capability = spec update + validator upgrade, never
  a clever script.
* Peg-outs execute ONLY after K=3 L1 finality; the bridge never
  front-runs consensus, and NEVER executes without a 2-of-3 authority
  approval quorum (fail closed — `mark_pegout_executed` refuses with
  fewer than two valid, distinct, genesis-registered approvals).
* Clock discipline (chrony, ±100 ms) on all four validators — the
  consensus time rules (strictly increasing, ≤ now+120 s) stay correct
  under skew, but a trailing proposer stalls its own slot until its
  clock catches up (F-4 in the params second-read).
* The sequencer commits L2 state ONLY after the settle tx is applied
  on L1 (`tx_applied`), and re-syncs `(seq, root)` from L1 on every
  boot.
* No mempool tx mints anything: the gateway waits for `tx_applied`
  before crediting L2.
* Every coordinator restart replays its disk chain and verifies every
  block (snapshot + blocks.jsonl) — data-loss incidents recover by
  replay, as already demonstrated in this workspace.

## Phase-1 honest limits (say them in the announcement)

Fixed validator set (no on-chain rotation), no slashing, single
bridge operator (2-of-3 multisig documented as the first upgrade),
L2 execution committee-attested (full op log on-chain for public
fraud detection; validity proofs = Phase 2), no Fiat–Shamir ROM proof
for the composed scheme. These limits are in the spec suite with
their mitigations — they are the plan, not a surprise.

> **Update 2026-12-11 (Phase 2/3 build):** slashing IS now live
> (equivocation evidence, `attest kind:"slashing_evidence"`, deposit
> caps from genesis), the L2 carries an on-chain reserve invariant +
> Merkle exit tree, and users hold a trustless forced-exit hatch.
> The remaining limits are in §"Honest disclosure" at the end.

---

## Key-isolation ceremony (do this BEFORE genesis, with a witness)

The whole security model depends on five key families NEVER sharing
entropy. Verify each step out loud:

1. **Validator keys** (`val{0..3}.seed`) — generated on their own
   host with `ecyc-wallet gen`, PoP-verified in genesis. Never leave
   the validator host in plaintext (systemd `LoadCredential`/compose
   secrets mount them).
2. **Bridge key** (`bridge.seed`) + hot-wallet secp key — the bridge
   signs testnet4 peg-outs; its L1 identity is separate from every
   validator. 2-of-3 rollout: generate the two cold keys OFFLINE,
   record their xpubs, document the spending ceremony.
3. **Sequencer key** (`sequencer.seed`) — signs ONLY settle_l2 bodies.
   The backup sequencer has its OWN seed (l2d-backup), never a copy.
4. **User keys** — alice/bob/battery are demo/devnet wallets; the
   BATTERY wallet exists to be spent (sacrificial checks never touch
   custody — an earlier battery version drained custody and the
   reserve check caught it: AUDIT_ADDENDUM §2.9).
5. **Challenge-ladder keys** (`keys/ladder-t*.seed` derived under the
   `ECyc-L1/chal/v1` domain; tier-3 = /dev/urandom at genesis build
   with the SECRET DISCARDED) — collision-free with all of the above
   by domain separation + distinct derivation. The duel-oracle key
   (`duel-oracle.seed`) signs ONLY duel statements under
   `ECyc-L1/duel/v1`.
6. Print each address, compare against `addrs.json` and the genesis
   validators list, have the witness initial the page.

## genesis.ladder.json verification (before launch)

The LIVE ladder is `deploy/launch/genesis.ladder.live.json` (amounts
mirror `deploy/launch/production.json`: 0.05 / 0.2 / 1 / 5 BTC; expiry
heights 4320 / 21600 / 43200 / never — created by the params
second-reader pass; previously NO live ladder file existed, F-3). The
devnet ladder (`l1ops/genesis.ladder.json`) remains the test profile.

```
python3 challenge-cli/challenge_cli.py list    # 4 tiers, amounts, expiry
python3 - <<'EOF'   # instance matrices are deterministic: re-derive
import sys; sys.path.insert(0, "challenge-cli")
from challenge_cli import instance_matrix
import json
recs = json.load(open("deploy/launch/genesis.ladder.live.json"))["ladder"]
for r in recs:
    if r["scheme"] == "sis":
        a = instance_matrix("ecycl1-testnet4", r["tier"], r["n"], r["k"], r["q"])
        assert len(a) == r["k"] and len(a[0]) == r["n"]
print("ladder instances re-derived OK")
EOF
```

Then verify the GENESIS document itself: `ecyc-l1d --genesis` nodes
refuse to start on any genesis whose ladder shapes are wrong
(`verify_genesis` checks tier uniqueness, SIS sanity, v3 pk shape,
validator PoPs, checkpoint header).

## Staged TVL caps (the deposit circuit breaker)

`deploy/launch/production.json` carries the schedule; the gateway
enforces the current cap at its single deposit entry point
(`ECYC_TVL_CAP_SATS`):

| From (UTC) | Cap |
|---|---|
| 2026-12-25 | 2.0 BTC |
| 2027-01-25 | 10.0 BTC |
| 2027-02-25 | 50.0 BTC |

Raise the cap by editing the gateway environment + restarting it (a
config change, NOT a consensus change). The reserve invariant
(custody ≥ supply) is enforced IN CONSENSUS on every batch that
attests a supply, independent of the cap.

## Peg-out authority ops (2-of-3, wired)

The peg-out authority is TWO quorums, one ceremony:

* **Control plane (L1).** Three ECyc-SIS seeds (`auth{0,1,2}.seed`),
  pks registered in the genesis document, one seed per authority
  host. A payout executes only when the bridge holds ≥ 2 approvals
  over `ECyc-L1/pegout/v1 ‖ sha256d(intent+btc_txid)` — and the L1
  consensus verifier re-checks the bundle at `mark_pegout_executed`
  (identity binding: pk must equal the registered pk). Fewer than
two valid distinct approvals = the intent simply never executes
  (fail closed). The approval binds to the exact payout txid, so an
  approval can never be replayed against a different Bitcoin spend.
* **Funds plane (testnet4).** The payout hot wallet is a 2-of-3
  P2WSH (`bridge-hot-{0,1,2}.secp`); the two keys that sign the
  witness are the two APPROVING authority indices — the control
  plane literally drives the funds plane. No single secp key can
  move bridge funds.

Ceremony requirements:

1. `auth{i}.seed` and `bridge-hot-{i}.secp` for the SAME i live on
   the same authority host (the approval key and its hot-wallet leg
   are a pair; losing host i removes ONE approval and ONE hot key —
   both quorums survive the loss of one host).
2. The devnet keeps all three on one box because it is a test
   profile; the live deployment MUST NOT.
3. Migration step (day-0, before enabling payouts): sweep any funds
   on the legacy single-key P2WPKH hot wallet into the 2-of-3 P2WSH
   (`build_pegout` in `ecyc_bridge.py` remains as the sweep tool,
   marked legacy).
4. Authority members read `/pegout-pending` on the bridge for the
   candidate payout txids and approve via `/approve-pegout` with
  `ecyc-wallet sign-context` over the mirrored context
   (`common.py::pegout_context_bytes`). The acceptance battery's
   Phase H is the rehearsal: forge, duplicate, short-quorum, wrong-
   payout and the positive 2-of-3 close are all exercised LIVE on
   every run.

## Sequencer failover drill (rehearse twice before launch)

1. `systemctl kill --kill-who=main ecyc-l2d` (or `pkill -f ecyc_l2d.py`).
2. The backup (`ecyc-l2d-backup`, passive) watches two things: the
   primary's lease freshness (`l1ops/l2-lease.json`, 20 s expiry) and
   the primary's port. When both say dead, it promotes itself and
   settles.
3. Semantics, stated plainly: the backup adopts the last L1-settled
   state. Ops pending at the primary were never settled — users
   resubmit. Settled history is never lost.
4. Users meanwhile lose NOTHING: the forced-exit hatch never depends
   on any sequencer (`peg_out mode:"l2_forced"` against a finalized
   root).
5. Failback: stop the backup, remove the lease file, restart the
   primary (it re-takes the lease automatically).
6. The acceptance battery phase F exercises this whole drill LIVE
   (kill → promotion → settle through the backup → restore) — do not
   launch until it is green on the production host.

## Safe-mode incident response (the tier-3 / reserve-break runbook)

Safe mode is DESIGNED, not feared — it is what a working circuit
breaker looks like:

1. **What triggers it (automatically, in consensus):** a valid tier-3
   challenge claim (production-instance forgery), or any
   reserve-invariant break. A "verifier"-path duel lock freezes the
   same surface.
2. **What freezes:** bridge peg-outs, new deposit registrations,
   peg-ins, new L2 batches, routine upgrades.
3. **What keeps working (the no-deadlock promise):** L1 transfers,
   forced exits (peg_out mode:"l2_forced"), challenge claims,
   CounterProofs, slashing evidence. Users can ALWAYS reach their
   value.
4. **Your first 30 minutes:** confirm the trigger on-chain
   (`status.safe_mode_reason`), snapshot everything, announce with
   the affected txid, and verify forced exits still process. Do NOT
   rush an upgrade: upgrades carry the full proof bundle + 72 h
   timelock precisely so you cannot act hastily under pressure.
5. **Recovery:** a `proof_upgrade` with the fix's bundle (Lean
   commitment hash, estimator bound ≥ 2^128, acceptance-suite root)
   clears the locks after the timelock; a `CounterProof` with a real
   counterexample kills a bad upgrade and slashes its deposit.

## Monitoring (already wired)

Prometheus scrapes `/metrics` on all four validators
(`deploy/launch/prometheus/`); Grafana dashboard + alert rules are in
`deploy/launch/grafana/`. The alerts that page you:

* `L2ReserveInvariantBroken` (critical — the freeze condition)
* `SafeModeActive` / `ConsensusLocksActive` (critical)
* `L1ChainStalled` (critical — quorum check; one validator down is
  survivable at 3/4)
* `BTCAnchorLag` (warning — BIP-94 burst periods are known-slow)
* `L2SettlementStalled` (warning — failover decision point)
* `ChallengeVaultClaimed` (critical — tier 2 = high-severity alert,
  tier 3 = safe mode already automatic)
* `TVLCapApproached` (info)

## Honest disclosure (updated 2026-12-11 — say them in the announcement)

1. **Lean linkage — FIRST LEMMAS PROVEN (2026-12-11), refinement
   still partial.** The three §6 first lemmas (applied-txid replay,
   reserve invariant, anchor chain-extension) are machine-checked
   over the chain model in `lean/` (Lean 4.36, core-only, no `sorry`,
   standard axioms only), with an executable mirror pair
   (`lean/Ecyc/Tests.lean` + `rust/crates/ecyc-l1/tests/lean_mirror.rs`,
   same scenario, same numbers). This is a proof about a faithful
   MODEL with stated abstractions (`lean/MODELING.md` — PoW/BIP-94 as
   `hdr.valid`, custody-key discipline, u64 as Nat), not a verified
   extraction; the generated Rust↔model correspondence is the
   documented next step. The ECyc-SIS signature remains
   Lean-certified separately.
2. **Fuzzing status — BOTH verifiers fuzzed (2026-12-11).** The
   btc-port went through a REAL AFL++ campaign (124,301 execs,
   ASan+UBSan; 15 SIGABRTs found+fixed; post-fix clean — see §4.8 of
   the audit addendum). The RUST node's own input surfaces now went
   through a REAL cargo-fuzz campaign (libFuzzer, nightly, overflow
   checks on): HTTP framing (`rpc::read_request`), hex decoding,
   varints/raw-tx, JSON tx/block dispatch, and L2 merkle proofs. It
   found TWO real defects — FZ-R1 (`compress_bits` zero encoding not
   round-tripping) and FZ-R2 (a crafted witness varint length
   overflowing `parse_raw_tx`'s bounds check — a reachable panic from
   `pegin_claim`'s attacker-supplied `tx_hex`) — both fixed with
   regression tests and the exact fuzzer bytes in the corpus; the
   post-fix campaign runs clean. Harness: `rust/fuzz/run_campaign.sh`
   (run it longer / in CI before mainnet).
3. **Single-author PoA rules — second pass DONE + eviction
   regression-tested.** The oracle re-implementation (full-chain rule
   audit on all four replicas, 13/13 single-rule mutation matrix,
   live tampered-replay differential; IR-1/IR-2/IR-3 found+fixed)
   plus NEW: the mempool eviction policy named by the auditors now
   has direct regression tests
   (`rust/crates/ecyc-l1/tests/mempool_eviction.rs` — conflicting
   double-spend evicted at assembly; stale replays evicted before
   the next proposal). A THIRD-party human review against the
   report's checklist is still worth commissioning.
4. **Peg-out authority: 2-of-3 WIRED + the CEREMONY EXISTS.** The
   control plane (2-of-3 ECyc-SIS approvals, identity-bound,
   consensus-verifier, fail closed) and the funds plane (2-of-3
   P2WSH hot wallet) are both wired and exercised live every battery
   run (Phase H). The key ceremony itself is now tooling:
   `deploy/ceremony/authority_ceremony.py` (generate 0600 seeds;
   verify — seed hygiene, identity binding re-derived through the
   REAL make-genesis, quorum, and the funded P2WSH address),
   verified against the devnet AND a fresh-key live simulation. The
   LIVE ceremony (real hosts, real custody) remains a human act —
   see `deploy/ceremony/CEREMONY-NOTES.md`.
5. **Phase 2 enforcement scope.** L2 execution remains
   committee-attested with the full op log on-chain; on-chain fraud
   ENFORCEMENT (validity proofs or fraud-proof slashing of execution)
   is future work — the ladder, locks, and upgrades test the
   ASSUMPTIONS, not the L2 engine's correctness.
6. **The devnet tier-3 challenge key is derivable by design** (test
   seed, documented in bootstrap_devnet.py) so the freeze path is
   testable. The LIVE genesis must be built WITHOUT
   `--ladder-v3-seed` — the launch checklist verifies the live
   builder log shows "SECRET DISCARDED".
7. **Replica-resync is manual.** A replica that rejects its peers'
   chain (correctly refusing invalid data) has no automated
   state-download/replay resync yet; recovery is re-provisioning
   from a peer's data dir. Phase 2: snapshot download + verified
   replay.
