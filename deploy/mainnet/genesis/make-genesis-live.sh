#!/bin/sh
# The LIVE genesis — run ONCE on the bootstrap host (GO_LIVE_2026-12-25
# runbook section 'Genesis'). bootstrap_devnet.py is the TESTED MIRROR
# of this command; verify_genesis at every node boot is the backstop.
set -eu
DIR=$(dirname "$0")
exec $DIR/../binaries/ecyc-l1d --make-genesis genesis-live.json \
  --chain ecycl1-testnet4 \
  --validators 4 \
  --val-seeds <dir-with-the-4-ceremony-seeds> \
  --rpc-urls v0.example:19701,v1.example:19701,v2.example:19701,v3.example:19701 \
  --profile live \
  --go-live 2026-12-25T00:00:00Z \
  --checkpoint-height <live-testnet4-tip-at-launch> \
  --checkpoint-hash <tip-hash> --checkpoint-header <160-hex> \
  --custody-addr <custody-addr-from-keys-ceremony> \
  --deposit-sats 1000000 \
  --ladder $DIR/../launch/genesis.ladder.live.json \
  --pegout-authority-keys <dir-with-auth{0,1,2}.seed> \
  --pegout-quorum 2
