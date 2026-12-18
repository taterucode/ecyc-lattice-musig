## mode: audit — full-chain rule audit

- genesis block (RPC): structurally VALID (chain ok, height 0, empty prev, no sigs, time >= go_live)
- val0: 156 blocks replayed through the oracle — ALL RULES HOLD
- val1: 156 blocks replayed through the oracle — ALL RULES HOLD
- val2: 156 blocks replayed through the oracle — ALL RULES HOLD
- val3: 156 blocks replayed through the oracle — ALL RULES HOLD
- cross-replica tip agreement at common height h156: 1 distinct block hash(es) over 4 replicas (1 = all replicas sealed the same chain)
- total block-verdicts recomputed independently: 624

## mode: mutate — mutation matrix + live replay differential

- mutation source: a real h11 block (tip of val0 at audit time), verified valid first
- REJECTED R1 chain id -> oracle flags ['R1']
- REJECTED R2 height gap -> oracle flags ['R2', 'R8']
- REJECTED R3 broken linkage -> oracle flags ['R3']
- REJECTED R4 time regression -> oracle flags ['R4']
- REJECTED R5 future time -> oracle flags ['R5']
- REJECTED R7 proposer out of range -> oracle flags ['R7']
- REJECTED R8 off-slot proposer -> oracle flags ['R8']
- REJECTED R9 txid commitment -> oracle flags ['R9']
- REJECTED R10 phantom txid list -> oracle flags ['R10']
- REJECTED R12 duplicate signer -> oracle flags ['R12']
- REJECTED R13 forged signer pk -> oracle flags ['R13', 'R15']
- REJECTED R14 malformed sig rows -> oracle flags ['R14', 'R15']
- REJECTED R15 quorum stripped -> oracle flags ['R15']
- mutation matrix: 13/13 single-rule mutants rejected with the correct rule id

- live differential (IR-1): tampered blocks.jsonl (off-slot proposer at h1) -> ecyc-l1d boot REFUSED: ['disk load failed: replay failed at block 1: off-slot proposer 2 (expected 1)']
- control: untampered chain boots and replays: OK (['[ecyc-l1d] chain ecycl1-testnet4 tip h157 loaded 157 blocks from disk; listening on 127.0.0.1:19778'])

oracle report: /home/z/my-project/ecyc-one/l1ops/../verification-logs/poa-oracle-20261211T205918Z.md
