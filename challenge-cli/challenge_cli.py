#!/usr/bin/env python3
"""ECyc One challenge-cli — inspect vaults, solve SIS instances offline,
verify witnesses, and submit ChallengeClaim / leak / duel / upgrade
transactions to L1.

    challenge-cli list
    challenge-cli solve <tier> [-o witness.json]     # exact LLL attack
    challenge-cli verify <tier> --witness w.json    # offline consensus mirror
    challenge-cli submit <tier> --witness w.json --wallet keys/battery.seed
    challenge-cli duel --tier 3 --sig transcript.json --cpp REJECT \
        --oracle keys/duel-oracle.seed              # differential duel
    challenge-cli upgrade --bundle-hash <hex> --acceptance-root <hex> \
        --params n,k,q,beta --bits 128 --deposit 500000 --wallet <seed>
    challenge-cli counter --witness counter.json --wallet <seed>

The SIS instance and witness formats mirror
rust/crates/ecyc-l1/src/challenge.rs byte-for-byte (SHA-256 streams).
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
L1OPS = os.path.join(os.path.dirname(HERE), "l1ops")
sys.path.insert(0, L1OPS)
from common import L1, Wallet, hx, unhex  # noqa: E402

CHALLENGE_DOMAIN = b"ECyc-L1/chal/v1"
DUEL_DOMAIN = b"ECyc-L1/duel/v1"
UPGRADE_DOMAIN = b"ECyc-L1/upg/v1"
L1_URL = os.environ.get("ECYC_L1", "http://127.0.0.1:19701")


# ---------------------------------------------------------------- mirrors

def instance_matrix(chain_id, tier, n, k, q):
    """Exact mirror of LadderRec::instance_matrix (challenge.rs)."""
    a = []
    for i in range(k):
        row = []
        for j in range(n):
            d = hashlib.sha256(
                CHALLENGE_DOMAIN + b"|A|" + chain_id.encode()
                + tier.to_bytes(8, "big")
                + i.to_bytes(8, "big") + j.to_bytes(8, "big")
            ).digest()
            row.append(int.from_bytes(d[:8], "big") % q)
        a.append(row)
    return a


def witness_nullifier(tier, z):
    h = hashlib.sha256(
        CHALLENGE_DOMAIN + b"|nf|" + tier.to_bytes(8, "big")
        + b"".join(v.to_bytes(8, "big", signed=True) for v in z)
    ).digest()
    return hx(h)


def v3_challenge_context(tier, msg_index):
    return hashlib.sha256(
        CHALLENGE_DOMAIN + b"|v3msg|"
        + tier.to_bytes(8, "big") + msg_index.to_bytes(8, "big")
    ).digest()


def verify_witness(chain_id, rec, z):
    """Offline mirror of the on-chain SIS check. Returns (ok, reason)."""
    n, k, q, beta = rec["n"], rec["k"], rec["q"], rec["beta"]
    if len(z) != n:
        return False, f"witness length {len(z)} != n {n}"
    if all(v == 0 for v in z):
        return False, "zero witness"
    if any(abs(v) > beta for v in z):
        return False, f"entry outside [-beta,beta] (beta={beta})"
    a = instance_matrix(chain_id, rec["tier"], n, k, q)
    for i in range(k):
        acc = sum(a[i][j] * z[j] for j in range(n))
        if acc % q != 0:
            return False, f"row {i}: A.z != 0 (mod q)"
    return True, "valid SIS witness"


# ---------------------------------------------------------------- solving

def solve_sis(chain_id, rec, rounds=8):
    """Exact lattice attack on the tier's SIS instance: LLL on the
    (n+k)-dim q-ary kernel lattice, then randomization restarts until a
    vector lands inside the beta ball. Real cryptanalysis — the same
    attack class the tiers are calibrated against (LLL for the toy
    tiers; higher tiers need BKZ and will NOT solve here, by design)."""
    from sympy import Matrix

    n, k, q, beta = rec["n"], rec["k"], rec["q"], rec["beta"]
    a = instance_matrix(chain_id, rec["tier"], n, k, q)
    # basis rows: [ e_i | C*A[:,i] ] and [ 0 | C*q*e_j ]
    # a vector with zero tail => kernel element mod q
    C = max(1, q // (2 * beta))  # balance the z-dim against the mod-q dim
    basis = []
    for i in range(n):
        row = [0] * (n + k)
        row[i] = 1
        for j in range(k):
            row[n + j] = C * a[j][i]
        basis.append(row)
    for j in range(k):
        row = [0] * (n + k)
        row[n + j] = C * q
        basis.append(row)
    m = Matrix(basis)
    reduced = m.lll()
    for _ in range(rounds):
        for r in reduced.tolist():
            if all(x == 0 for x in r[n:]):
                z = r[:n]
                if any(v != 0 for v in z) and all(abs(v) <= beta for v in z):
                    ok, why = verify_witness(chain_id, rec, z)
                    if ok:
                        return [int(v) for v in z]
        # randomize: shuffle sign pattern via unimodular-ish restart
        import random
        rnd = random.Random(rounds)
        rows = reduced.tolist()
        for _ in range(4):
            i1, i2 = rnd.randrange(len(rows)), rnd.randrange(len(rows))
            c = rnd.choice([-2, -1, 1, 2])
            rows[i1] = [x + c * y for x, y in zip(rows[i1], rows[i2])]
        m = Matrix(rows)
        reduced = m.lll()
    return None


# ---------------------------------------------------------------- L1 ops

def ladder_state():
    return L1(L1_URL).call("ladder")


def submit_attest(wallet, body):
    w = Wallet(wallet, os.path.join(L1OPS, "genesis.json"))
    tx = w.sign_body(body)
    return L1(L1_URL).submit_tx(tx)


def cmd_list(_args):
    st = ladder_state()
    print(f"chain safe_mode = {st['safe_mode']}  locks = {list(st['locks'].keys())}")
    print(f"{'tier':<6}{'name':<18}{'scheme':<8}{'params':<26}{'vault':>12}  status")
    for t, rec in sorted(st["tiers"].items()):
        v = st["vaults"][t]
        params = (
            f"n={rec['n']} k={rec['k']} q={rec['q']} b={rec['beta']}"
            if rec["scheme"] == "sis" else "ECyc-SIS v3 (production)"
        )
        status = "CLAIMED" if v["claimed"] else ("cascaded" if v["cascaded"] else "open")
        print(f"{t:<6}{rec['name']:<18}{rec['scheme']:<8}{params:<26}{v['amount']:>12,}  {status}")
    if st["upgrade"]:
        print(f"upgrade: {json.dumps(st['upgrade'])}")


def cmd_solve(args):
    st = ladder_state()
    rec = st["tiers"][str(args.tier)]
    if rec["scheme"] != "sis":
        sys.exit("tier 3 is the production instance — if you can solve it, "
                 "the safe-mode freeze is the least of anyone's problems")
    print(f"solving tier {args.tier}: n={rec['n']} k={rec['k']} q={rec['q']} beta={rec['beta']} (LLL)…")
    z = solve_sis("ecycl1-testnet4", rec)
    if z is None:
        sys.exit("no witness found within the LLL budget "
                 "(higher tiers need BKZ — that is the point)")
    ok, why = verify_witness("ecycl1-testnet4", rec, z)
    print(f"witness: max|z|={max(abs(v) for v in z)} beta={rec['beta']} verify={why}")
    out = {"tier": args.tier, "z": z}
    with open(args.out or f"witness-t{args.tier}.json", "w") as f:
        json.dump(out, f)
    print(f"written: {args.out or f'witness-t{args.tier}.json'}")


def cmd_verify(args):
    st = ladder_state()
    rec = st["tiers"][str(args.tier)]
    w = json.load(open(args.witness))
    ok, why = verify_witness("ecycl1-testnet4", rec, w["z"])
    print(why)
    print(f"nullifier: {witness_nullifier(args.tier, w['z'])}")
    sys.exit(0 if ok else 1)


def cmd_submit(args):
    st = ladder_state()
    rec = st["tiers"][str(args.tier)]
    w = json.load(open(args.witness))
    if rec["scheme"] == "sis":
        ok, why = verify_witness("ecycl1-testnet4", rec, w["z"])
        if not ok:
            sys.exit(f"refusing to submit: {why}")
    body = {
        "type": "attest", "kind": "challenge_claim", "declarer": "",
        "tier": args.tier, "witness": w,
    }
    from common import Wallet
    wal = Wallet(args.wallet, os.path.join(L1OPS, "genesis.json"))
    body["declarer"] = wal.addr()
    res = submit_attest(args.wallet, body)
    print(json.dumps(res, indent=2))


def cmd_duel(args):
    """Construct a differential-duel claim: transcript sig + C++ verdict
    attested by the duel oracle (devnet oracle key lives in l1ops/keys)."""
    sig = json.load(open(args.sig))
    st = ladder_state()
    rec = st["tiers"][str(args.tier)]
    stmt = hashlib.sha256(
        DUEL_DOMAIN + args.tier.to_bytes(8, "big")
        + sig["msg_index"].to_bytes(8, "big") + args.cpp.encode()
    ).digest()
    from common import Wallet
    oracle = Wallet(args.oracle, os.path.join(L1OPS, "genesis.json"))
    osig = oracle.sign_context_bytes(DUEL_DOMAIN + stmt)
    body = {
        "type": "attest", "kind": "diff_duel", "declarer": "",
        "tier": args.tier, "msg_index": sig["msg_index"],
        "sig": sig["sig"], "cpp_verdict": args.cpp, "oracle_sig": osig,
    }
    wal = Wallet(args.wallet, os.path.join(L1OPS, "genesis.json"))
    body["declarer"] = wal.addr()
    res = submit_attest(args.wallet, body)
    print(json.dumps(res, indent=2))


def cmd_upgrade(args):
    n, k, q, beta = [int(x) for x in args.params.split(",")]
    body = {
        "type": "attest", "kind": "proof_upgrade", "declarer": "",
        "bundle_hash": args.bundle_hash, "acceptance_root": args.acceptance_root,
        "estimator_bits": args.bits, "deposit": args.deposit,
        "params": {"n": n, "k": k, "q": q, "beta": beta},
    }
    wal = Wallet(args.wallet, os.path.join(L1OPS, "genesis.json"))
    body["declarer"] = wal.addr()
    res = submit_attest(args.wallet, body)
    print(json.dumps(res, indent=2))


def cmd_counter(args):
    w = json.load(open(args.witness))
    body = {
        "type": "attest", "kind": "counter_proof", "declarer": "",
        "witness": w,
    }
    wal = Wallet(args.wallet, os.path.join(L1OPS, "genesis.json"))
    body["declarer"] = wal.addr()
    res = submit_attest(args.wallet, body)
    print(json.dumps(res, indent=2))


def main():
    p = argparse.ArgumentParser(description="ECyc One challenge ladder CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    s = sub.add_parser("solve"); s.add_argument("tier", type=int)
    s.add_argument("-o", "--out", default=None)
    v = sub.add_parser("verify"); v.add_argument("tier", type=int)
    v.add_argument("--witness", required=True)
    s2 = sub.add_parser("submit"); s2.add_argument("tier", type=int)
    s2.add_argument("--witness", required=True)
    s2.add_argument("--wallet", default=os.path.join(L1OPS, "keys", "battery.seed"))
    d = sub.add_parser("duel"); d.add_argument("--tier", type=int, required=True)
    d.add_argument("--sig", required=True); d.add_argument("--cpp", required=True)
    d.add_argument("--oracle", default=os.path.join(L1OPS, "keys", "duel-oracle.seed"))
    d.add_argument("--wallet", default=os.path.join(L1OPS, "keys", "battery.seed"))
    u = sub.add_parser("upgrade")
    u.add_argument("--bundle-hash", required=True)
    u.add_argument("--acceptance-root", required=True)
    u.add_argument("--params", required=True, help="n,k,q,beta")
    u.add_argument("--bits", type=int, default=128)
    u.add_argument("--deposit", type=int, default=0)
    u.add_argument("--wallet", required=True)
    c = sub.add_parser("counter"); c.add_argument("--witness", required=True)
    c.add_argument("--wallet", required=True)

    args = p.parse_args()
    {"list": cmd_list, "solve": cmd_solve, "verify": cmd_verify,
     "submit": cmd_submit, "duel": cmd_duel, "upgrade": cmd_upgrade,
     "counter": cmd_counter}[args.cmd](args)


if __name__ == "__main__":
    main()
