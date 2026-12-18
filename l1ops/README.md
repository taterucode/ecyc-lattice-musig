# l1ops — the ECyc One operating stack

```
bootstrap_devnet.py   # fetch the LIVE testnet4 tip, build genesis, launch 4 validators
run_ops.py            # supervised bridge + L2 sequencer + gateway
acceptance_l1l2.py    # the phases A–E battery against the running network
common.py             # esplora + L1 RPC + wallet + bech32 + BIP-143 (KAT-pinned)
ecyc_bridge.py        # testnet4 anchor loop + deposit watcher + peg-out executor
ecyc_l2d.py           # deterministic L2 engine + committee-attested sequencer
ecyc_gateway.py       # the single-network surface (:19999, dashboard + JSON-RPC)
ecyc_cli.py           # the CLI (ecyc status / send / swap / perp / shield / attest …)
```

## Quick start (devnet)

```bash
python3 bootstrap_devnet.py     # 4 validators at :19701–19704, genesis at the live tip
python3 run_ops.py             # bridge :19850 · l2d :19900 · gateway :19999
python3 ecyc_cli.py status     # one network: BTC testnet4 + L1 + L2
python3 acceptance_l1l2.py      # the battery (writes verification-logs/)
```

## Ports

| :port | what | notes |
|---|---|---|
| 19701–19704 | validators | /health, /metrics, POST /rpc |
| 19850 | bridge | /status, /deposits, POST /deposit-for |
| 19900 | L2 sequencer | POST /rpc (submit_op, status, settle_now) |
| 19999 | gateway | / (dashboard), /rpc (all user ops) |
| 8080 / 18081 | classic v2 / v3 nodes | continuity of the original stack |

## The seven L1 tx types

transfer · register_deposit · pegin_claim · peg_out · btc_checkpoint ·
settle_l2 · attest — nothing else is consensus. Everything complex
lives on L2 by design (`unknown tx type '…' — L1 is minimal by
design; complex operations belong to L2`).

## Docs

* `../specs/ecyc-l1.md` — chain spec (SHRINCS form)
* `../specs/ecyc-btc-anchor.md` — SPV anchor rules (incl. the live-tested exception-exit rule)
* `../specs/ecyc-l2-settlement.md` — L2 engine + settlement
* `../specs/ecyc-single-network.md` — the one-network contract
* `../GO_LIVE_2026-12-25_L1_RUNBOOK.md` — the launch runbook
* `../AUDIT_ADDENDUM_L1L2.md` — what the battery found and fixed
