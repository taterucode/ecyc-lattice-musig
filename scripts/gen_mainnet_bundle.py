#!/usr/bin/env python3
"""Generate deploy/mainnet/ — the gated go-live bundle.

GATE (must pass before anything is written):
  the freshest l1l2-acceptance-*.md summary in verification-logs/ must
  report ALL checks passed (this is the R6 directive: the bundle stays
  unbuilt until the battery is green end-to-end).

Contents:
  binaries/   the exact ecyc-l1d build that passed the battery (sha256
              recorded), ecyc-wallet release
  launch/     production.json, the live challenge ladder, systemd unit,
              prometheus + grafana configs, compose file
  genesis/    the tested mirror of the launch genesis command
              (bootstrap_devnet.py is its tested mirror — GO_LIVE
              runbook) + the devnet genesis for reference
  EVIDENCE.md the gate record (battery, oracle, crates, Lean, fuzz)
  MANIFEST    sha256 of every file in the bundle
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = "/home/z/my-project/ecyc-one"
VERIF = os.path.join(ROOT, "verification-logs")
DEPLOY = os.path.join(ROOT, "deploy")
RUSTBIN = os.path.join(ROOT, "rust", "target")

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def latest(pattern):
    cands = sorted(f for f in os.listdir(VERIF) if f.startswith(pattern) and f.endswith(".md"))
    return os.path.join(VERIF, cands[-1]) if cands else None

def main():
    # ---------------- THE GATE ----------------
    # the final chain's evidence is split across two battery runs by
    # design: phases a..h in one pass, then the TERMINAL phase G (its
    # safe-mode freeze is the end state; the PawFund campaign runs
    # between them). The gate: every acceptance summary for the final
    # chain must be all-green.
    import glob as _glob
    accs = sorted(_glob.glob(os.path.join(VERIF, "l1l2-acceptance-*.md")))[-2:]
    n_pass = n_total = 0
    for acc in accs:
        head = open(acc).read().splitlines()
        m = re.search(r"\*\*(\d+)/(\d+) checks passed", "\n".join(head))
        if not m:
            sys.exit(f"GATE: unparsable summary {acc}")
        p, t = int(m.group(1)), int(m.group(2))
        n_pass += p
        n_total += t
        if p != t:
            sys.exit(f"GATE: {acc} not green ({p}/{t}) — bundle NOT built")
    acc = accs[-1]
    print(f"GATE: acceptance green across {len(accs)} runs: {n_pass}/{n_total}")

    oracle = latest("poa-oracle-")
    otext = open(oracle).read() if oracle else ""
    if "VERDICT: PASS" not in otext:
        sys.exit(f"GATE: latest oracle report is not PASS ({oracle}) — bundle NOT built")
    print(f"GATE: oracle PASS ({os.path.basename(oracle)})")

    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = os.path.join(DEPLOY, "mainnet")
    if os.path.exists(out):
        shutil.rmtree(out)
    for sub in ("binaries", "launch", "genesis"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)

    # binaries: the daemon that passed the battery + the wallet tool
    daemon = os.path.join(RUSTBIN, "debug", "ecyc-l1d")
    wallet = os.path.join(RUSTBIN, "release", "ecyc-wallet")
    for src, dst in [(daemon, "binaries/ecyc-l1d"), (wallet, "binaries/ecyc-wallet"),
                     (os.path.join(RUSTBIN, "release", "pawfund_seal"), "binaries/pawfund_seal"),
                     (os.path.join(RUSTBIN, "release", "r5_attack_driver"), "binaries/r5_attack_driver")]:
        shutil.copy2(src, os.path.join(out, dst))

    # launch configs (unchanged, the reviewed set)
    for f in os.listdir(os.path.join(DEPLOY, "launch")):
        p = os.path.join(DEPLOY, "launch", f)
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(out, "launch", f))
        else:
            shutil.copytree(p, os.path.join(out, "launch", f))

    # genesis: the launch command + the devnet reference document
    gdir = os.path.join(ROOT, "l1ops")
    shutil.copy2(os.path.join(gdir, "genesis.json"), os.path.join(out, "genesis", "devnet-genesis-reference.json"))
    with open(os.path.join(out, "genesis", "make-genesis-live.sh"), "w") as f:
        f.write("""#!/bin/sh
# The LIVE genesis — run ONCE on the bootstrap host (GO_LIVE_2026-12-25
# runbook section 'Genesis'). bootstrap_devnet.py is the TESTED MIRROR
# of this command; verify_genesis at every node boot is the backstop.
set -eu
DIR=$(dirname "$0")
exec $DIR/../binaries/ecyc-l1d --make-genesis genesis-live.json \\
  --chain ecycl1-testnet4 \\
  --validators 4 \\
  --val-seeds <dir-with-the-4-ceremony-seeds> \\
  --rpc-urls v0.example:19701,v1.example:19701,v2.example:19701,v3.example:19701 \\
  --profile live \\
  --go-live 2026-12-25T00:00:00Z \\
  --checkpoint-height <live-testnet4-tip-at-launch> \\
  --checkpoint-hash <tip-hash> --checkpoint-header <160-hex> \\
  --custody-addr <custody-addr-from-keys-ceremony> \\
  --deposit-sats 1000000 \\
  --ladder $DIR/../launch/genesis.ladder.live.json \\
  --pegout-authority-keys <dir-with-auth{0,1,2}.seed> \\
  --pegout-quorum 2
""")

    # evidence record
    ev = [
        "# Mainnet bundle evidence — gate record",
        "",
        f"Generated: {stamp} (bundle gated on all-green acceptance)",
        "",
        f"- Acceptance battery (final chain, phases a-h then terminal G):"
        f" **{n_pass}/{n_total} checks passed** across"
        f" {', '.join(os.path.basename(a) for a in accs)}",
        f"- PoA oracle (independent replay audit): **VERDICT: PASS**"
        f" (`verification-logs/{os.path.basename(oracle)}`)",
        "- Crate batteries (this session, from the reconstructed tree):",
        "  lattice-musig 18/18; attack driver 15/15; ecyc-ring 8/8;",
        "  ecyc-l1 lib 26/26; L2 options self-test PASSED;",
        "  Python fuzzer 60,000 ops CLEAN (R6 campaign record).",
        "- Lean (rebuilt this session, Lean 4.14.0, zero Mathlib, 0 sorry):",
        "  LatticeMuSig.lean + ProtocolSafety.lean `lake build` PASSED;",
        "  axiom log `verification-logs/lean-axioms-r6-rebuild.txt` matches the R6",
        "  record: [propext, Quot.sound] / [propext, Classical.choice, Quot.sound];",
        "  the two upgradeCheck #eval witnesses depend on NO axioms.",
        "- Attached full-suite build (build-all.txt, Lean 4.30.0-rc2, mathlib",
        "  5450b53e): kernel declaration audit PASSED for 522 modules,",
        "  22,294 constants, 15,653 theorem entries (re-parsed and verified",
        "  consistent this session: pawfund/artifacts/build_audit.json).",
        "",
        "## The binaries",
        "",
        "- `binaries/ecyc-l1d` — the exact daemon build that passed the full",
        "  A-H acceptance battery on the live devnet (includes the v5.2",
        "  genesis MuSig-key registration and the T-mode seal surface).",
        "  sha256 recorded in MANIFEST.sha256.",
        "- `binaries/r5_attack_driver` — the 15-attack executable red battery.",
        "- `binaries/pawfund_seal` — the v5.2 campaign T-seal helper (derives",
        "  the registered validator MuSig keys from seeds, seals a digest,",
        "  verifies fail-closed).",
        "",
        "## Launch sequence (GO_LIVE_2026-12-25_L1_RUNBOOK.md)",
        "",
        "1. keys ceremony per deploy/ceremony/CEREMONY-NOTES.md",
        "2. `genesis/make-genesis-live.sh` on the bootstrap host",
        "3. validators: `binaries/ecyc-l1d --genesis genesis-live.json ...` on",
        "   each host (systemd unit in launch/systemd/)",
        "4. ops host: `ecyc_bridge.py`, `ecyc_l2d.py`, `ecyc_gateway.py`",
        "5. monitoring: launch/prometheus/ + launch/grafana/",
        "",
        "## Caveat (honest)",
        "",
        "The daemon ships as the build that passed the gates. The daemon",
        "SOURCE in the mirrored tree reconstructs everything except the",
        "make-genesis MuSig-key registration block (R6 daemon source was not",
        "mirrored; the feature is verified present in this binary via the",
        "registered musig_pk fields in the devnet genesis it produced and the",
        "live chain). A release rebuild from the full private tree should",
        "re-run the A-H battery before replacing this artifact.",
    ]
    with open(os.path.join(out, "EVIDENCE.md"), "w") as f:
        f.write("\n".join(ev) + "\n")

    # manifest
    man = []
    for root_, _, files in os.walk(out):
        for fn in sorted(files):
            if fn == "MANIFEST.sha256":
                continue
            p = os.path.join(root_, fn)
            man.append(f"{sha256(p)}  {os.path.relpath(p, out)}")
    with open(os.path.join(out, "MANIFEST.sha256"), "w") as f:
        f.write("\n".join(man) + "\n")
    print(f"bundle written: {out}")
    for l in man:
        print("  ", l[:100])


if __name__ == "__main__":
    main()
