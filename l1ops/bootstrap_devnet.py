#!/usr/bin/env python3
"""Bootstrap the ECyc-L1 devnet: validator keys, demo wallets, genesis
(checkpointed at the LIVE testnet4 tip), and 4 validator processes."""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import L1, Esplora, L1OPS, Wallet, gen_wallet

RUST = os.path.join(L1OPS, "..", "rust", "target", "release")
KEYS = os.path.join(L1OPS, "keys")
NODES = os.path.join(L1OPS, "nodes")
LOGS = os.path.join(L1OPS, "logs")
GENESIS = os.path.join(L1OPS, "genesis.json")
VAL_PORTS = [19701, 19702, 19703, 19704]
N_VALS = len(VAL_PORTS)

DEV_MINT = 10_000_000  # 0.1 BTC per demo account at genesis (DEVNET ONLY)


def ensure_dirs():
    for d in [KEYS, LOGS] + [os.path.join(NODES, f"val{i}") for i in range(N_VALS)]:
        os.makedirs(d, exist_ok=True)


def archive_stale_node_data(genesis_digest):
    """R4-audit fix (oracle VERDICT: FAIL root cause): blocks.jsonl is
    append-only across sessions, so re-bootstrapping with a NEW genesis
    (e.g. a fresh live testnet4 checkpoint) leaves blocks from the OLD
    genesis mixed into the same file — h1 from an old anchor next to
    h141 from a new one — which is exactly what the independent PoA
    oracle flagged (R3/R4 at h1, R2/R3 at h141) and what made the
    untampered full-replay control unbootable. Guard: each node dir
    caches the genesis digest it was built under; on mismatch, archive
    blocks.jsonl + snapshot.json before the validators boot."""
    import shutil
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    for i in range(N_VALS):
        d = os.path.join(NODES, f"val{i}")
        bj = os.path.join(d, "blocks.jsonl")
        marker = os.path.join(d, "genesis.sha")
        recorded = open(marker).read().strip() if os.path.exists(marker) else ""
        if recorded != genesis_digest:
            if os.path.exists(bj):
                dst = os.path.join(d, f"stale-{stamp}")
                os.makedirs(dst, exist_ok=True)
                for fn in ("blocks.jsonl", "snapshot.json"):
                    p = os.path.join(d, fn)
                    if os.path.exists(p):
                        shutil.move(p, os.path.join(dst, fn))
                print(f"[bootstrap] archived stale node data for val{i} -> {dst}")
        open(marker, "w").write(genesis_digest)


def val_seed(i):
    """Deterministic devnet validator seeds (devnet-only; the live
    profile requires out-of-band seed files)."""
    f = os.path.join(KEYS, f"val{i}.seed")
    if not os.path.exists(f):
        import hashlib

        seed = hashlib.sha256(f"ecycl1-devnet validator {i} key seed v1".encode()).hexdigest()
        with open(f, "w") as fh:
            fh.write(seed)
    return f


def auth_seed(i):
    """Deterministic devnet peg-out authority seeds (devnet-only; the
    live profile REQUIRES out-of-band seed files — the 2-of-3 authority
    must never be three keys on one host in production)."""
    f = os.path.join(KEYS, f"auth{i}.seed")
    if not os.path.exists(f):
        import hashlib

        seed = hashlib.sha256(f"ecycl1-devnet bridge authority {i} key seed v1".encode()).hexdigest()
        with open(f, "w") as fh:
            fh.write(seed)
    return f


def make_wallets(names):
    addrs = {}
    for name in names:
        f = os.path.join(KEYS, f"{name}.seed")
        if not os.path.exists(f):
            gen_wallet(f, GENESIS, tag=f"ecycl1-devnet {name}")
        addrs[name] = Wallet(f, GENESIS).addr()
    return addrs


def make_genesis(checkpoint, dev_mints):
    h, bhash, header = checkpoint
    addrs = json.load(open(os.path.join(L1OPS, "addrs.json")))
    # devnet-only: the tier-3 challenge key is DERIVABLE so the
    # safe-mode freeze path is testable end-to-end. Live genesis uses
    # /dev/urandom and discards the secret (ecyc-l1d --ladder, no seed).
    import hashlib as _hl
    v3_seed = _hl.sha256(b"ecycl1-devnet ladder tier-3 challenge key v1").hexdigest()
    oracle_seed = _hl.sha256(b"ecycl1-devnet duel oracle key v1").hexdigest()
    with open(os.path.join(KEYS, "duel-oracle.seed"), "w") as f:
        f.write(oracle_seed)
    for i in range(3):
        auth_seed(i)  # peg-out authority keys must exist before genesis
    args = [
        os.path.join(RUST, "ecyc-l1d"),
        "--make-genesis", GENESIS,
        "--chain", "ecycl1-testnet4",
        "--validators", str(N_VALS),
        "--val-seeds", KEYS,
        "--rpc-urls", ",".join(f"127.0.0.1:{p}" for p in VAL_PORTS),
        "--profile", "dev",
        "--go-live", "2026-12-25T00:00:00Z",
        "--checkpoint-height", str(h),
        "--checkpoint-hash", bhash,
        "--checkpoint-header", header,
        # L2 backing-funds account (reserve invariant + forced exits)
        # and the validator slashing stake cap
        "--custody-addr", addrs["custody"],
        "--deposit-sats", "1000000",
        # the 4-tier self-enforcing challenge ladder
        "--ladder", os.path.join(L1OPS, "genesis.ladder.json"),
        "--ladder-v3-seed", v3_seed,
        # short devnet upgrade timelock so the state machine is
        # testable (live = 4320 blocks = 72 h at 60 s)
        "--upgrade-timelock-blocks", "12",
        # 2-of-3 peg-out authority (single-key payout path disabled)
        "--pegout-authority-keys", KEYS,
        "--pegout-quorum", "2",
    ]
    for addr, amount in dev_mints:
        args += ["--dev-mint", f"{addr}={amount}"]
    out = subprocess.run(args, capture_output=True, text=True, check=True)
    print(out.stdout.strip())


def start_validators():
    procs = []
    peers = ",".join(f"127.0.0.1:{p}" for p in VAL_PORTS)
    for i, port in enumerate(VAL_PORTS):
        logf = open(os.path.join(LOGS, f"val{i}.log"), "ab")
        p = subprocess.Popen(
            [
                os.path.join(RUST, "ecyc-l1d"),
                "--genesis", GENESIS,
                "--listen", f"127.0.0.1:{port}",
                "--val-id", str(i),
                "--val-seed-file", val_seed(i),
                "--data-dir", os.path.join(NODES, f"val{i}"),
                "--peers", peers,
            ],
            stdout=logf, stderr=logf,
        )
        procs.append(p)
    return procs


def wait_healthy(timeout=60):
    t0 = time.time()
    for i, port in enumerate(VAL_PORTS):
        l1 = L1(f"http://127.0.0.1:{port}")
        while time.time() - t0 < timeout:
            try:
                st = l1.status()
                print(f"val{i} up: chain={st['chain']} tip=h{st['height']} genesis={st['genesis_hash'][:16]}…")
                break
            except Exception:
                time.sleep(1)
        else:
            raise RuntimeError(f"validator {i} did not come up")


def main():
    ensure_dirs()
    print("[bootstrap] fetching live testnet4 checkpoint ...")
    esp = Esplora()
    h = esp.tip()
    bhash = esp.block(h)
    header = esp.block_header_hex(bhash)
    checkpoint = (h, bhash, header)
    print(f"[bootstrap] testnet4 tip: height {h} hash {bhash}")

    # step 1: genesis with no dev mints (wallets need its a_seed)
    make_genesis(checkpoint, [])
    # step 2: wallets + dev mints
    addrs = make_wallets(["alice", "bob", "bridge", "sequencer", "custody"])
    make_genesis(
        checkpoint,
        [
            (addrs["alice"], DEV_MINT),
            (addrs["bob"], DEV_MINT),
            (addrs["custody"], 4 * DEV_MINT),
        ],
    )
    print("[bootstrap] addrs:", json.dumps(addrs, indent=2))
    json.dump(addrs, open(os.path.join(L1OPS, "addrs.json"), "w"), indent=2)

    # R4-audit fix: self-clean stale node data before validators boot.
    from common import genesis_file_hash

    archive_stale_node_data(genesis_file_hash(GENESIS))
    g = json.load(open(GENESIS))
    print(
        f"[bootstrap] genesis ok: validators={len(g['validators'])} "
        f"quorum={g['params']['quorum']} interval={g['params']['block_interval']}s "
        f"btc_checkpoint=h{g['btc']['checkpoint_height']} "
        f"pegout_authority={len(g.get('pegout_authority', []))}x2-of-3"
    )
    # the bridge authority registry: pks straight from genesis, indexed
    reg = {
        "quorum": g.get("pegout_quorum") or 2,
        "keys": [
            {"index": i, "seed_file": f"keys/auth{i}.seed", "pk": pk}
            for i, pk in enumerate(g.get("pegout_authority", []))
        ],
    }
    json.dump(reg, open(os.path.join(L1OPS, "bridge-authority.json"), "w"), indent=2)
    print(f"[bootstrap] bridge authority registry: 2-of-3 written to l1ops/bridge-authority.json")

    print("[bootstrap] starting validators ...")
    start_validators()
    wait_healthy()
    print("[bootstrap] devnet is live. genesis:", GENESIS)


if __name__ == "__main__":
    main()
