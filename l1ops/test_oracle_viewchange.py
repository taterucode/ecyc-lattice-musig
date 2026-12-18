#!/usr/bin/env python3
"""Offline self-check for the R7 view-change oracle rules (R16-R19).

Runs poa_verdict over SYNTHETIC blocks (no live chain needed) and
asserts each rule fires exactly where it must — including that a
WELL-FORMED round-1 block (valid qc shape, right proposer) PASSES the
structural oracle. Exit 0 = all checks green.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poa_oracle as oracle

g = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "genesis.json")))
N = len(g["validators"])
QUORUM = g["params"]["quorum"]
NOW = int(__import__("time").time())

h = 5
base_core = {
    "chain": g["chain_id"],
    "height": h,
    "prev": "ab" * 32,
    "time": NOW - 10,
    "state_root": "cd" * 32,
    "proposer": h % N,
    "txids": [],
    "round": 0,
    "timeout_qc": None,
}
# structurally-plausible sigs: each carries its OWN validator's REAL
# genesis pk (R13 pk-binding is structural and must pass), with r_hi/z
# zero rows of the right shape (the daemon does the live crypto check)
def make_sig(i):
    return {"pk": copy.deepcopy(g["validators"][i]["pk"]),
            "r_hi": [[0] * 256 for _ in range(3)],
            "z": [[0] * 256 for _ in range(16)]}

sigs = [{"val_id": i, "sig": make_sig(i)} for i in range(QUORUM)]
sig = make_sig(0)  # qc votes use the shape only (R19 checks shape)
parent = ("ab" * 32, NOW - 60, h - 1)


def block(core=None, sigs_=None):
    c = copy.deepcopy(base_core) if core is None else copy.deepcopy(core)
    return {"core": c, "txs": [], "sigs": copy.deepcopy(sigs) if sigs_ is None else sigs_}


def qc(votes, round_=0, height=None):
    return {"height": h if height is None else height, "round": round_,
            "votes": [{"val_id": v, "sig": copy.deepcopy(sig)} for v in votes]}


def verdict(core):
    ok, failed, notes = oracle.poa_verdict(g, block(core), parent, NOW)
    return ok, failed, notes


PASS = 0
def check(name, cond, detail=""):
    global PASS
    print(("PASS" if cond else "FAIL"), "|", name, "|", detail)
    PASS += 1 if cond else 0
    if not cond:
        sys.exit(2)


# 1. round-0 well-formed: PASSES the structural oracle
ok, failed, _ = verdict(base_core)
check("round-0 well-formed passes", ok, f"failed={failed}")
# proposer must be height mod N at round 0
check("R8 fires at round 0 off-slot",
      "R8" in verdict({**base_core, "proposer": (h + 1) % N})[1])

# 2. R16: round 0 with a spurious qc
ok, failed, notes = verdict({**base_core, "timeout_qc": qc(range(QUORUM))})
check("R16 spurious round-0 qc rejected", "R16" in failed, str(notes))
# R16: negative round
ok, failed, notes = verdict({**base_core, "round": -1})
check("R16 negative round rejected", "R16" in failed, str(notes))
# R16: non-integer round
ok, failed, notes = verdict({**base_core, "round": "1"})
check("R16 non-integer round rejected", "R16" in failed, str(notes))

# 3. round-1 happy shape: right proposer + valid qc -> passes
core_r1 = {**base_core,
           "round": 1,
           "proposer": (h + 1) % N,
           "timeout_qc": qc(range(QUORUM))}
ok, failed, notes = verdict(core_r1)
check("round-1 well-formed passes", ok, f"failed={failed} {notes}")

# 4. R17: wrong proposer at round 1
core = {**core_r1, "proposer": (h + 2) % N}
ok, failed, notes = verdict(core)
check("R17 off-slot round-1 proposer rejected", "R17" in failed, str(notes))

# 5. R18: round 1 without qc
ok, failed, notes = verdict({**core_r1, "timeout_qc": None})
check("R18 round-1 without qc rejected", "R18" in failed, str(notes))
# R18: qc certifies the wrong round
ok, failed, notes = verdict({**core_r1,
                             "timeout_qc": qc(range(QUORUM), round_=5)})
check("R18 qc wrong round rejected", "R18" in failed, str(notes))
# R18: qc for a different height
ok, failed, notes = verdict({**core_r1,
                             "timeout_qc": qc(range(QUORUM), height=h + 3)})
check("R18 qc wrong height rejected", "R18" in failed, str(notes))

# 6. R19: below-quorum qc
ok, failed, notes = verdict({**core_r1,
                             "timeout_qc": qc(range(QUORUM - 1))})
check("R19 below-quorum qc rejected", "R19" in failed, str(notes))
# R19: duplicate voters
ok, failed, notes = verdict({**core_r1,
                             "timeout_qc": qc([0] * QUORUM)})
check("R19 duplicate qc voters rejected", "R19" in failed, str(notes))
# R19: unregistered val_id
ok, failed, notes = verdict({**core_r1,
                             "timeout_qc": qc([0, 1, 99][:QUORUM])})
check("R19 unregistered qc voter rejected", "R19" in failed, str(notes))
# R19: malformed vote rows
bad_votes = [{"val_id": i, "sig": {"pk": [[0] * 8], "r_hi": [], "z": []}}
             for i in range(QUORUM)]
ok, failed, notes = verdict({**core_r1,
                             "timeout_qc": {"height": h, "round": 0, "votes": bad_votes}})
check("R19 malformed qc rows rejected", "R19" in failed, str(notes))

# 7. backward compatibility: a legacy core WITHOUT the round key
#    (serde default 0) must still pass exactly as before
legacy = {k: v for k, v in base_core.items() if k not in ("round", "timeout_qc")}
ok, failed, notes = oracle.poa_verdict(g, {"core": legacy, "txs": [], "sigs": copy.deepcopy(sigs)}, parent, NOW)
check("legacy core (no round key) still passes", ok, f"failed={failed}")

print(f"\nALL {PASS} CHECKS PASS")
