# CEREMONY-NOTES.md — the peg-out authority key ceremony (operator procedure)

The 2-of-3 authority is wired in code (reviews/pegout-authority.md);
this is the operational act that puts real keys behind it. The tool is
`deploy/ceremony/authority_ceremony.py`. Everything below was
simulated end-to-end on 2026-12-11 (fresh `generate` → real
`ecyc-l1d --make-genesis` registration → `verify`, all green, logs in
`verification-logs/ceremony-sim-*.md`).

## The live ceremony (before building the live genesis)

1. **Per authority host i ∈ {0,1,2}** (three DIFFERENT machines, each
   held by a different authority member):
   - generate the seed ON THE AUTHORITY HOST:
     `python3 deploy/ceremony/authority_ceremony.py generate --out <dir>`
     (creates `auth{i}.seed`, 0600, 32 bytes from the OS CSPRNG;
     the tool refuses to overwrite existing seeds without `--force`);
   - keep the seed on that host; NEVER send the seed itself anywhere.
2. **Seed fingerprints to the bootstrap host**: each authority member
   sends only the sha256 of their seed file (printed by the tool and
   recorded in `ceremony-record.json`) over an authenticated channel.
3. **Bootstrap host**: collect the three seeds out-of-band (encrypted
   transfer or removable media, per your custody policy) into one
   directory `auth-keys/` — this is the LAST time the three seeds
   coexist; they are needed together only for
   `--pegout-authority-keys` at `--make-genesis` (the pks registered
   in genesis are the public keys; after genesis is built, the seeds
   never need to be in one place again).
4. **Hot wallet** (funds plane): generate the three secp keys the
   same way (`--hot-out`), one per host, and fund the printed
   `tb1…` 2-of-3 P2WSH address from the bridge treasury.
5. **Verify BEFORE building the live genesis**:

       python3 deploy/ceremony/authority_ceremony.py verify \
         --genesis <live-genesis.json> --keys auth-keys \
         --hot-keys hot-keys --expected-hot-addr <funded-address>

   The tool re-derives the registered pks by re-running the REAL
   `ecyc-l1d --make-genesis` with the collected seeds (identity
   binding — no re-implemented crypto), checks the seeds (0600,
   32-byte, pairwise distinct), the 2-of-3 quorum, and that the
   2-of-3 P2WSH hot-wallet address matches the funded one.

## What the ceremony does NOT cover (stated plainly)

- Key BACKUP/rollover: a lost authority seed means that member must be
  replaced by a new ceremony + a genesis re-build BEFORE go-live
  (post-go-live rotation is not implemented; Phase 2 with on-chain
  authority rotation is the documented upgrade).
- Physical/operational security of the hosts themselves, and the
  authenticated channel used for fingerprints — ops responsibilities.
- The devnet keys are DETERMINISTIC (`bootstrap_devnet.py::auth_seed`)
  so the battery can exercise the 2-of-3 flow live; the live profile
  MUST use seeds from this ceremony (the launch checklist already
  requires out-of-band seed files).
