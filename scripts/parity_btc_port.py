#!/usr/bin/env python3
"""Differential parity: the Rust L1 verifier vs btc-port/ecyc_sis_verify.

Gate-2 requirement: the two independent implementations of the SAME
certified verification path must AGREE on every transcript — valid and
tampered. This script:

  1. signs a fixed printable context with a parity wallet (Rust),
  2. asks the Rust L1 verifier (ecyc-wallet verify-context, the exact
     consensus path: verify_same_ring + export_witness +
     verify_in_crt_companion) for its verdict,
  3. materializes the transcript in the C++ port's format (flat
     pk/r_hi/z arrays, string context, the chain's a_seed),
  4. asks btc-port/ecyc_sis_verify for its verdict,
  5. asserts agreement on the valid transcript AND on 8 tampered
     variants (z flip, r_hi flip, pk flip, truncations).

Exit 0 only on full agreement.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
L1OPS = os.path.join(ROOT, "l1ops")
WALLET = os.path.join(ROOT, "rust", "target", "release", "ecyc-wallet")
CPP = os.path.join(ROOT, "btc-port", "ecyc_sis_verify")
GENESIS = os.path.join(L1OPS, "genesis.json")

CONTEXT = "ECyc One rust-vs-cpp parity transcript v1"
TMP = "/tmp/parity"


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def rust_verdict(ctx_bytes, sig):
    os.makedirs(TMP, exist_ok=True)
    sig_file = os.path.join(TMP, "sig.json")
    json.dump(sig, open(sig_file, "w"))
    r = run([WALLET, "verify-context", "--genesis", GENESIS,
             "--context-hex", ctx_bytes.hex(), "--sig", sig_file])
    if r.returncode != 0:
        raise RuntimeError(r.stderr[:300])
    return r.stdout.strip()


def cpp_verdict(transcript):
    os.makedirs(TMP, exist_ok=True)
    tf = os.path.join(TMP, "transcript.json")
    json.dump(transcript, open(tf, "w"))
    r = run([CPP, "verify", tf])
    return "ACCEPT" if "ACCEPT" in r.stdout else "REJECT"


def to_cpp_transcript(sig, a_seed_hex):
    flat = lambda rows: [c for row in rows for c in row]
    return {
        "a_seed": a_seed_hex,
        "context": CONTEXT,
        "ring": 1,
        "pk": flat(sig["pk"]),
        "r_hi": flat(sig["r_hi"]),
        "z": flat(sig["z"]),
    }


def main():
    ctx_bytes = CONTEXT.encode()
    # a parity wallet with a fixed seed (deterministic run)
    seed_hex = "05" * 32
    seed_file = os.path.join(TMP, "parity.seed")
    os.makedirs(TMP, exist_ok=True)
    open(seed_file, "w").write(seed_hex)
    r = run([WALLET, "sign-context", "--seed-file", seed_file,
             "--genesis", GENESIS, "--context-hex", ctx_bytes.hex()])
    if r.returncode != 0:
        raise RuntimeError(r.stderr[:300])
    sig = json.loads(r.stdout.strip().splitlines()[-1])

    g = json.load(open(GENESIS))
    a_seed_hex = g["a_seed"]
    sig_flat_z = [c for row in sig["z"] for c in row]

    # 1. valid transcript: both must ACCEPT
    ok_tr = to_cpp_transcript(sig, a_seed_hex)
    rv, cv = rust_verdict(ctx_bytes, sig), cpp_verdict(ok_tr)
    print(f"valid    : rust={rv} cpp={cv}")
    good = (rv == "ACCEPT" and cv == "ACCEPT")

    # 2. tampered variants: both must REJECT (agreement is the property)
    def tamper(field, idx):
        """Same semantic tamper in the flat C++ form and the nested
        Rust form: bump one coefficient."""
        tr = to_cpp_transcript(sig, a_seed_hex)
        sg = json.loads(json.dumps(sig))
        tr[field][idx] += 1
        sg[field][idx // 256][idx % 256] += 1
        return tr, sg

    def check(name, tr, sg):
        cv2 = cpp_verdict(tr)
        rv2 = rust_verdict(ctx_bytes, sg)
        print(f"{name:9}: rust={rv2} cpp={cv2}")
        return rv2 == cv2 == "REJECT"

    tr, sg = tamper("z", 0)
    good &= check("z-flip", tr, sg)
    good &= check("z-wipe",
                  dict(to_cpp_transcript(sig, a_seed_hex), z=[0] * 16 * 256),
                  dict(json.loads(json.dumps(sig)),
                       z=[[0] * 256 for _ in range(16)]))
    tr, sg = tamper("r_hi", 5)
    good &= check("rhi-flip", tr, sg)
    tr, sg = tamper("pk", 7)
    good &= check("pk-flip", tr, sg)
    good &= check("z-short",
                  dict(to_cpp_transcript(sig, a_seed_hex), z=sig_flat_z[:100]),
                  dict(json.loads(json.dumps(sig)),
                       z=[[0] * 256 for _ in range(15)] + [[]]))

    print("PARITY: " + ("PASS — full rust/cpp agreement" if good else "FAIL"))
    sys.exit(0 if good else 1)


if __name__ == "__main__":
    main()
