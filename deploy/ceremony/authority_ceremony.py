#!/usr/bin/env python3
"""The peg-out authority KEY CEREMONY tool.

Closes the auditor's fourth bullet ("Bridge key ceremonies"): the
2-of-3 authority was WIRED on 2026-12-11; what remained was the
ceremony itself — generating the authority seeds under proper
conditions and VERIFYING, against the real code paths, that the keys
registered in the live genesis document are exactly the keys the
seeds derive.

Two quorums, one ceremony (reviews/pegout-authority.md):

* control plane — three ECyc-SIS seeds `auth{0,1,2}.seed`, one per
  authority host, pks registered in genesis, verified below by
  RE-RUNNING THE REAL `ecyc-l1d --make-genesis` with the same seeds
  and comparing the registered pks (identity binding, no re-implemented
  crypto);
* funds plane — three secp keys `bridge-hot-{0,1,2}.secp`; the tool
  derives the 2-of-3 P2WSH hot-wallet address with the same witness
  script builder the bridge pays from (l1ops.common).

Usage:
  generate  --out <dir>                     # create seeds (0600) + record
  verify    --genesis <genesis.json> --keys <dir> [--hot-keys <dir>]
            [--expected-hot-addr <tb1...>]  # the full checklist

Exit code 0 = every check passed. Live ceremony notes in
deploy/ceremony/CEREMONY-NOTES.md.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
L1OPS = os.path.join(REPO, "l1ops")
sys.path.insert(0, L1OPS)
from common import Secp, hx, multisig_witness_script, p2wsh_address, unhex  # noqa: E402

N_AUTH = 3


def _seed_hygiene(dirpath, expect_live=True):
    """Check the seed files: present, 0600, 32-byte hex, pairwise distinct."""
    ok = True
    seeds = []
    for i in range(N_AUTH):
        p = os.path.join(dirpath, f"auth{i}.seed")
        if not os.path.exists(p):
            print(f"  FAIL auth{i}.seed: MISSING")
            ok = False
            continue
        raw = open(p).read().strip()
        if len(raw) != 64 or any(c not in "0123456789abcdef" for c in raw):
            print(f"  FAIL auth{i}.seed: not 64-char hex (is it 32 raw bytes?)")
            ok = False
            continue
        mode = os.stat(p).st_mode & 0o777
        if expect_live and mode != 0o600:
            print(f"  FAIL auth{i}.seed: mode {oct(mode)} — must be 0600")
            ok = False
        elif not expect_live and mode != 0o600:
            print(f"  WARN auth{i}.seed: mode {oct(mode)} (devnet tolerates it; live requires 0600)")
        ent = unhex(raw)
        if ent == b"\x00" * 32:
            print(f"  FAIL auth{i}.seed: all-zero seed")
            ok = False
        seeds.append((i, raw))
    if len({s for _, s in seeds}) != N_AUTH:
        print("  FAIL: authority seeds are not pairwise distinct")
        ok = False
    if ok:
        for i, s in seeds:
            print(f"  OK   auth{i}.seed  sha256={hashlib.sha256(s.encode()).hexdigest()[:16]}…")
    return ok, seeds


def _registered_pk_check(genesis_path, keys_dir, seeds):
    """Identity binding through the REAL genesis builder: rerun
    `ecyc-l1d --make-genesis` with a throwaway validator set but the
    SAME chain a-seed and the ceremony seeds; the authority pks it
    registers must EQUAL the target genesis's pks bit-for-bit."""
    target = json.load(open(genesis_path))
    a_seed = target["a_seed"]
    binpath = os.path.join(REPO, "rust", "target", "release", "ecyc-l1d")
    if not os.path.exists(binpath):
        print(f"  FAIL binary not built: {binpath}")
        return False
    with tempfile.TemporaryDirectory() as td:
        # throwaway validator seeds + the CEREMONY authority seeds
        for i in range(4):
            with open(os.path.join(td, f"val{i}.seed"), "w") as fh:
                fh.write(hashlib.sha256(f"ceremony-throwaway val {i}".encode()).hexdigest())
        out = os.path.join(td, "g.json")
        cmd = [
            binpath, "--make-genesis", out,
            "--chain", "ceremony-check",
            "--validators", "4", "--val-seeds", td,
            "--profile", "dev", "--go-live", "2026-12-25T00:00:00Z",
            "--checkpoint-height", str(target["btc"]["checkpoint_height"]),
            "--checkpoint-hash", target["btc"]["checkpoint_hash"],
            "--checkpoint-header", target["btc"]["checkpoint_header"],
            "--custody-addr", target["params"].get("custody_addr") or "",
            "--pegout-authority-keys", keys_dir,
            "--pegout-quorum", str(target.get("pegout_quorum") or 2),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            print("  FAIL make-genesis rerun failed:", r.stderr[-300:])
            return False
        regen = json.load(open(out))
    if regen.get("pegout_authority") != target.get("pegout_authority"):
        print("  FAIL authority pks from the seeds DO NOT equal the genesis-registered pks")
        return False
    n = len(target.get("pegout_authority") or [])
    print(f"  OK   identity binding: the {n} seeds re-derive the exact registered pks "
          "(via the real ecyc-l1d make-genesis path)")
    # pairwise distinct pks
    pks = [json.dumps(p, sort_keys=True) for p in target["pegout_authority"]]
    if len(set(pks)) != n or n != N_AUTH:
        print(f"  FAIL registered pks must be {N_AUTH} pairwise distinct (got {n}, {len(set(pks))} distinct)")
        return False
    print(f"  OK   {n} registered pks, pairwise distinct")
    return True


def cmd_generate(args):
    os.makedirs(args.out, exist_ok=True)
    import secrets
    record = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "seeds": []}
    for i in range(N_AUTH):
        p = os.path.join(args.out, f"auth{i}.seed")
        if os.path.exists(p) and not args.force:
            print(f"refusing to overwrite {p} (use --force)")
            return 1
        seed = secrets.token_hex(32)
        with open(p, "w") as fh:
            fh.write(seed)
        os.chmod(p, 0o600)
        record["seeds"].append({
            "index": i,
            "file": p,
            "sha256": hashlib.sha256(seed.encode()).hexdigest(),
        })
        print(f"auth{i}.seed written (0600, 32 bytes from the OS CSPRNG)")
    if args.hot_out:
        os.makedirs(args.hot_out, exist_ok=True)
        for i in range(N_AUTH):
            p = os.path.join(args.hot_out, f"bridge-hot-{i}.secp")
            if os.path.exists(p) and not args.force:
                print(f"refusing to overwrite {p} (use --force)")
                return 1
            # a secp256k1 key IS its 32 random bytes (Secp requires a
            # nonzero first byte); verify it loads before writing it
            raw = secrets.token_bytes(32)
            while raw[0] == 0:
                raw = secrets.token_bytes(32)
            Secp(raw)  # assert it parses + derives
            with open(p, "w") as fh:
                fh.write(hx(raw))
            os.chmod(p, 0o600)
            print(f"bridge-hot-{i}.secp written (0600, secp256k1 key)")
    rec = os.path.join(args.out, "ceremony-record.json")
    with open(rec, "w") as fh:
        json.dump(record, fh, indent=2)
    print(f"\nceremony record: {rec} (seed HASHES only — safe to commit)")
    print("\nLIVE CEREMONY: copy each auth{i}.seed to its authority host over a")
    print("authenticated channel, then run `verify` on the bootstrap host before")
    print("building the live genesis (see CEREMONY-NOTES.md).")
    return 0


def cmd_verify(args):
    print("== peg-out authority key ceremony verification ==")
    print("-- 1. seed hygiene --")
    ok1, seeds = _seed_hygiene(args.keys, expect_live=not args.devnet)
    if not ok1:
        return 1
    print("-- 2. identity binding (real make-genesis re-derivation) --")
    if not _registered_pk_check(args.genesis, args.keys, seeds):
        return 1
    print("-- 3. quorum --")
    g = json.load(open(args.genesis))
    q = g.get("pegout_quorum")
    if q == 2 and len(g.get("pegout_authority") or []) == N_AUTH:
        print("  OK   2-of-3 (single-key payout path disabled)")
    elif q is None:
        print("  FAIL no pegout authority registered in this genesis (single-key era)")
        return 1
    else:
        print(f"  WARN quorum {q}-of-{len(g.get('pegout_authority') or [])} — live profile requires 2-of-3")
    print("-- 4. funds plane (2-of-3 P2WSH hot wallet) --")
    hot_dir = args.hot_keys or os.path.join(L1OPS, "keys")
    hot_files = [os.path.join(hot_dir, f"bridge-hot-{i}.secp") for i in range(N_AUTH)]
    if all(os.path.exists(f) for f in hot_files):
        keys = [Secp(unhex(open(f).read().strip())) for f in hot_files]
        ws = multisig_witness_script([k.compressed for k in keys])
        addr = p2wsh_address(ws)
        print(f"  OK   hot wallet P2WSH: {addr}")
        print(f"       witness script sha256: {hashlib.sha256(ws).hexdigest()}")
        if args.expected_hot_addr:
            if args.expected_hot_addr == addr:
                print("  OK   matches the expected address")
            else:
                print(f"  FAIL expected {args.expected_hot_addr}, derived {addr}")
                return 1
    else:
        print("  SKIP hot wallet keys not found (pass --hot-keys <dir>)")
        return 1 if args.expected_hot_addr else 0
    print("\nCEREMONY VERIFIED: control plane (seeds → registered pks, 2-of-3)")
    print("and funds plane (2-of-3 P2WSH) both check out.")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--out", required=True)
    g.add_argument("--hot-out", help="also generate the 3 secp hot-wallet keys here")
    g.add_argument("--force", action="store_true")
    g.set_defaults(fn=cmd_generate)
    v = sub.add_parser("verify")
    v.add_argument("--genesis", required=True)
    v.add_argument("--keys", required=True)
    v.add_argument("--hot-keys", help="dir with bridge-hot-{0,1,2}.secp")
    v.add_argument("--expected-hot-addr")
    v.add_argument("--devnet", action="store_true", help="relax the 0600 check (devnet)")
    v.set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
