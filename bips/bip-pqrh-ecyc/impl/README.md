# P2QRH-ECyc reference implementation pointers

Per the SHRINCS form factor, the reference implementation ships in
the repository tree (no code duplication here):

* **Rust (canonical):** `rust/crates/ecyc-sig` — sign / verify /
  proof-of-possession / m-party aggregation, v3 profile (s=3, ℓ=16);
  `rust/crates/ecyc-ring` — the coupled rings, NTT, Barrett,
  chamber decomposition.
* **Bitcoin-Core-style TU:** `btc-port/src/ecyc_sis.cpp` (+ standalone
  build `btc-port/ecyc_sis_verify`); Core patch
  `btc-port/bip-ecyc-integration.patch` (applies cleanly at pin
  `75d50cb2ccbd501881a88bf527fcb6dc0a050877`).
* **Lean 4:** `lean4/` — v2 structure theorems + the v3 zero-wrap
  coupling `decide` instantiations.
* **Transcripts:** `btc-port/recon_r{1,2}.json`, `btc-port/v3_r*.json`,
  `btc-port/v3_live_deploy.json` — cross-verified recordings the TU
  must accept.
* **Tests:** `cargo test --release --workspace` (33), the TU selftest,
  `scripts/tamper_fuzz.py` (100/100 rejections), and
  `l1ops/acceptance_l1l2.py` (the L1/L2 running-network battery).
