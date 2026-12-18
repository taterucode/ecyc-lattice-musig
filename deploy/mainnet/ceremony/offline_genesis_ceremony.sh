#!/usr/bin/env bash
# ECyc One mainnet genesis ceremony (OFFLINE host procedure).
#
# Run on an air-gapped host with the seed material present. Produces:
#   genesis-mainnet.json  — the chain's genesis (validators, anchor,
#                           staged caps reference, MuSig registrations)
#   CEREMONY.log          — a verbatim record for the evidence trail
# The resulting genesis is committed to deploy/mainnet/genesis/ and
# its sha256 recorded in SHA256SUMS. The ceremony host never touches
# the internet: the BTC anchor checkpoint is entered from a printed
# copy of the launch checklist.
set -euo pipefail
echo "ECyc One — offline mainnet genesis ceremony" | tee CEREMONY.log
echo "host: $(uname -srm)  date: $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a CEREMONY.log
command -v sha256sum >/dev/null || { echo "sha256sum required" | tee -a CEREMONY.log; exit 1; }
# 1. validator seeds: 4 x 32-byte secrets, generated OFFLINE
for i in 0 1 2 3; do
  if [ ! -f val$i.seed ]; then
    dd if=/dev/urandom of=val$i.seed bs=32 count=1 status=none
    chmod 400 val$i.seed
  fi
  echo "val$i.seed sha256: $(sha256sum val$i.seed | cut -d' ' -f1)" | tee -a CEREMONY.log
done
# 2. the anchor checkpoint (typed in from the printed launch checklist)
read -r -p "mainnet checkpoint height: " CP_HEIGHT
read -r -p "mainnet checkpoint hash (big-endian display order): " CP_HASH
echo "anchor: h${CP_HEIGHT} ${CP_HASH}" | tee -a CEREMONY.log
# 3. build the genesis with the offline builder
../genesis/make-genesis-live.sh "$CP_HEIGHT" "$CP_HASH" > genesis-mainnet.json
sha256sum genesis-mainnet.json | tee -a CEREMONY.log
echo "genesis-mainnet.json emitted; commit it under deploy/mainnet/genesis/" | tee -a CEREMONY.log
