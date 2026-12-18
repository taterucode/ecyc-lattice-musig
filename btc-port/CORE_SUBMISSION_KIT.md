# ECyc-SIS → Bitcoin Core submission kit

What exists, what "merge into Core" actually requires, and the exact
next actions. Written 2026-12-10 after re-verifying the patch against
the pinned Core commit.

---

## 1. What exists today (verified in this workspace)

| Artifact | State | Verified how |
|---|---|---|
| `bip-ecyc-integration.patch` | applies **cleanly** (dry-run + real) to Bitcoin Core pin `75d50cb2ccbd501881a88bf527fcb6dc0a050877` | fresh tarball of the pin + `patch -p1` (2026-12-10) |
| Patch scope | 9 files, 10 hunks: vendored BLAKE3 (`src/crypto/blake3/*`), the verification TU (`src/script/ecyc_sis.{cpp,h}`), CMake wiring (`src/CMakeLists.txt`, `src/crypto/CMakeLists.txt`) | patch header + apply log |
| `ecyc_sis_verify` (standalone of the same TU) | compiles -O2; selftest PASS (Barrett/NTT/schoolbook cross-checks); ACCEPTs live v3 transcripts; rejects **100/100** deterministic tamper mutations | `scripts/tamper_fuzz.py`, 2026-12-10 |
| `bip-draft-p2qrh-ecyc.md` | complete draft, zero placeholders (Abstract → Specification → Activation → Rationale → Reference implementation) | grep audit |
| Cost accounting | verify 2,402.5 µs (7.8× OpenSSL ECDSA, upper bound); 44,496 input-migrations/day at full blockspace; $1.08–$2.16 per input at live fee rates; 8,192 B witness | 12-page port report (block 979,522 snapshot) |

What is **not** done: the patched TU has not been compiled *inside* a
full Core build (needs Core's autotool/CMake toolchain + deps, ~30–60
min and several GB — out of scope for this sandbox); no Core unit tests
written; the patch is pinned, not rebased to current master.

## 2. What "merge into Core" actually requires (the honest ladder)

This is **not an ordinary PR**. Adding a new output type with a new
verification program is consensus-layer change; the bar is comparable
to a soft fork. The realistic sequence:

1. **bitcoin-dev list discussion** (weeks–months). Post the BIP draft +
   the measured cost model. Goal: does anyone care about a non-NIST
   lattice scheme for Bitcoin specifically?
2. **BIP assignment** (PR to `bitcoin/bips`; BIP editors review format,
   not merit). Realistic outcome: `BIP-xxxx` informational/Experimental
   status — *not* a consensus BIP.
3. **Reference implementation accepted as non-consensus code** — e.g.
   the verifier as a tool, or in a sidecar — lower bar, still needs a
   Core maintainer sponsor and Core-style tests (`src/test/`,
   functional tests).
4. **Consensus activation** (years, low probability): would require
   overwhelming community support, a wallet/hardware ecosystem, and
   surviving the comparison against NIST-standardized ML-DSA/SLH-DSA
   (FIPS 204/205) which Core reviewers will demand as the default.

### The three hard blockers to say out loud

- **Not standardized.** ECyc-SIS is a custom primitive, estimator-audited
  (SECURITY_ESTIMATES §7–8), not a NIST/IETF standard. Bitcoin
  conservatism will (correctly) prefer standardized primitives first.
- **Signature size.** 8,192 B vs ML-DSA-65's 3,309 B — you must win the
  argument on structure (no trusted setup, Lean-certified verification,
  fast verify at 2.4 ms), not size.
- **Single author, no third-party audit.** The AUDIT_DOSSIER lists what
  an independent audit must still cover; that is a prerequisite for any
  serious list discussion.

### Realistic best-case

The BIP + reference implementation are published, discussed, and kept
current out-of-tree (like many proposed BIPs); the migration economics
(methodology: live-snapshot blockspace model, per-input cost) and the
honest self-audit become your contribution to the sector's actual PQ
transition. That is a credible, achievable 6–12 month outcome.

## 3. Concrete next actions (in order)

1. **Rebase the patch** to current Core master; re-run the standalone
   cross-verification; build the full patched Core once (CI: a
   GitHub Actions job doing configure + build + `src/test/test_bitcoin`
   with the new TU wired in).
2. **Write Core-style tests**: unit tests for the TU (KATs from the
   recorded transcripts: `recon_r{1,2}.json`, `v3_r*.json`,
   `v3_live_deploy.json`), a tamper-rejection test, and a bench entry
   in `src/bench/`.
3. **Send the list email** (template below), plain-text, no marketing.
4. **Open the BIP PR** to `bitcoin/bips` after list feedback.
5. **Get the independent audit** (see AUDIT_DOSSIER §3) before pushing
   for anything beyond informational status.

## 4. List email template (bitcoin-dev@lists.linuxfoundation.org)

    Subject: [BIP-draft] P2QRH-ECyc: a post-quantum output type with a
    measured migration cost — request for feedback

    Hi all,

    The referenced quantum-attack work (arXiv:2612.13694) puts on-spend
    key recovery for secp256k1 at ~21 s on a primed fleet, which makes
    the exposed-P2PK supply a concrete migration target. I've drafted a
    post-quantum output type (BIP-draft P2QRH-ECyc) and ported its
    verifier as a Bitcoin-Core-style TU, to measure rather than assert
    what a lattice output type would cost the system:

    - verification program: module-SIS over coupled 2-cycle rings,
      d=256, verification re-checked in a CRT companion ring where a
      zero-wrap theorem is machine-checked (Lean 4);
    - measured on one vCPU class: 2,402.5 us/verify (-O2), i.e. a
      7.8x cost vs libsecp256k1 ECDSA (upper bound), witness 8,192 B;
    - at block 979,522 rates: 44,496 input-migrations/day at full
      blockspace, $1.08-2.16 per input — 90% of supply is *not* movable
      "in a couple of days" at these costs, which is the honest
      constraint any PQ migration plan has to plan around;
    - reference patch (9 files) applies cleanly at Core pin
      75d50cb2ccbd501881a88bf527fcb6dc0a050877; estimator audit of the
      parameters (attacker-favorable models) is published with the
      draft.

    I am explicitly *not* proposing a soft fork. I'm asking:

    1. Is a non-NIST lattice primitive worth discussing at all, or
       should the draft be re-scoped as an ML-DSA comparison vehicle?
    2. What would the list want to see in the cost model before it is
       useful (per-input accounting, witness discount interaction,
       hardware-wallet verify budgets)?

    Draft + reproducible audit + transcripts: [repo link]
    Port report: 12 pages, attached.

    — [name]

## 5. Files in this kit

    btc-port/
      bip-draft-p2qrh-ecyc.md          the BIP draft
      bip-ecyc-integration.patch       9-file Core patch (pin 75d50cb2)
      ECYC-SIS_BITCOIN_CORE_PORT_REPORT.pdf   measured cost model (12 pp)
      ecyc_sis_verify                  standalone build of the same TU
      src/ecyc_sis.cpp                 the TU source
      recon_r{1,2}.json, v3_r*.json   recorded cross-verified transcripts
      CORE_SUBMISSION_KIT.md           this file
