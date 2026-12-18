#!/usr/bin/env python3
"""Incremental KAT check: BIP-340 + BIP-341 tweak/bech32m core."""
import csv
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
import btctap
from btctap import (schnorr_verify, schnorr_sign, taproot_output_key,
                    taproot_scriptpubkey, p2tr_address, unhex)

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "btc-vectors")
fails = 0

# ---- BIP-340 ----
okv = okf = tot_v = tot_f = 0
with open(os.path.join(VEC, "test-vectors.csv")) as f:
    for row in csv.DictReader(f):
        pub = unhex(row["public key"])
        msg = unhex(row["message"])
        sig = unhex(row["signature"])
        should = row["verification result"].strip().upper() == "TRUE"
        tot_v += 1
        if schnorr_verify(msg, pub, sig) == should:
            okv += 1
        else:
            print("BIP340 verify FAIL idx", row["index"])
        sk = row.get("secret key", "").strip()
        if sk and should and len(unhex(sk)) == 32:
            tot_f += 1
            try:
                if schnorr_sign(msg, unhex(sk), unhex(row["aux_rand"])) == sig:
                    okf += 1
                else:
                    print("BIP340 sign FAIL idx", row["index"])
            except Exception as ex:
                print("BIP340 sign EXC idx", row["index"], ex)
print(f"BIP-340: verify {okv}/{tot_v}, sign {okf}/{tot_f}")
fails += (tot_v - okv) + (tot_f - okf)

# ---- BIP-341 wallet vectors: tweak + scriptPubKey + address ----
from btctap import (tapscript_leaf_hash, taproot_merkle_root,
                    tap_tweak, encode_segwit_addr)

def tree_root(node):
    """BIP-341 scriptTree -> merkle root. A leaf is {script, leafVersion};
    a branch is a 2-element list [left, right] (structural order — the
    spec's lex ordering is applied inside merkle_combine)."""
    if node is None:
        return None
    if isinstance(node, list):
        left = tree_root(node[0])
        right = tree_root(node[1]) if len(node) > 1 else None
        if right is None:
            return left
        return btctap.merkle_combine(left, right)
    return tapscript_leaf_hash(unhex(node["script"]),
                               node.get("leafVersion", 0xC0))

wt = json.load(open(os.path.join(VEC, "wallet-test-vectors.json")))
ok_spk = ok_tweak = ok_addr = tot = 0
for case in wt["scriptPubKey"]:
    given = case.get("given", {})
    if not given.get("internalPubkey"):
        continue
    tot += 1
    x = unhex(given["internalPubkey"])
    root = tree_root(given.get("scriptTree"))
    inter = case.get("intermediary", {})
    qx, parity = tap_tweak(x, root)
    if inter.get("merkleRoot") is not None:
        if root == unhex(inter["merkleRoot"]):
            ok_tweak += 1
        else:
            print("BIP341 root FAIL:", json.dumps(given)[:80])
    if inter.get("tweak") and root is None:
        # key-path tweak is TapTweak(x) with no root
        t = int.from_bytes(btctap.tagged_hash("TapTweak", x), "big")
        if t == int.from_bytes(unhex(inter["tweak"]), "big"):
            ok_tweak += 1
    exp = case.get("expected", {})
    if exp.get("scriptPubKey"):
        if taproot_scriptpubkey(qx) == unhex(exp["scriptPubKey"]):
            ok_spk += 1
        else:
            print("BIP341 spk FAIL:", json.dumps(given)[:80])
    if exp.get("bip350Address"):
        hrp = exp["bip350Address"].split("1")[0]
        if encode_segwit_addr(hrp, 1, qx) == exp["bip350Address"]:
            ok_addr += 1
        else:
            print("BIP341 addr FAIL:", exp["bip350Address"])
print(f"BIP-341: {ok_spk}/{tot} scriptPubKey, {ok_tweak} tweak/root, {ok_addr}/{tot} bech32m")
fails += (tot - ok_spk) + (tot - ok_addr)



# ---- BIP-341 sighash: reproduce sigMsg/sigHash for all 7 inputs ----
import struct
def parse_unsigned_tx(raw):
    pos = 0
    def rd(n):
        nonlocal pos; b = raw[pos:pos+n]; pos += n; return b
    def rd_varint():
        nonlocal pos; first = raw[pos]; pos += 1
        if first < 253: return first
        if first == 253: v = struct.unpack("<H", rd(2))[0]
        elif first == 254: v = struct.unpack("<I", rd(4))[0]
        else: v = struct.unpack("<Q", rd(8))[0]
        return v
    version = struct.unpack("<i", rd(4))[0]
    n_in = rd_varint()
    inputs = []
    for _ in range(n_in):
        txid = rd(32); vout = struct.unpack("<I", rd(4))[0]
        sl = rd_varint(); rd(sl); seq = struct.unpack("<I", rd(4))[0]
        inputs.append((txid, vout, seq))
    n_out = rd_varint()
    outputs = []
    for _ in range(n_out):
        amt = struct.unpack("<Q", rd(8))[0]; sl = rd_varint()
        outputs.append((rd(sl), amt))
    locktime = struct.unpack("<I", rd(4))[0]
    return version, inputs, outputs, locktime

from btctap import taproot_sighash, schnorr_sign as _ss, schnorr_verify as _sv, tap_tweak
kp = wt["keyPathSpending"][0]
ver, ins, outs, lt = parse_unsigned_tx(unhex(kp["given"]["rawUnsignedTx"]))
utxos = kp["given"]["utxosSpent"]
amounts = [u["amountSats"] for u in utxos]
spks = [unhex(u["scriptPubKey"]) for u in utxos]
ok_sh = ok_msg = ok_wit = tot = 0
for inp in kp["inputSpending"]:
    tot += 1
    g, inter, exp = inp["given"], inp["intermediary"], inp["expected"]
    idx, ht = g["txinIndex"], g["hashType"]
    my_hash = taproot_sighash(ver, lt, ins, outs, idx, amounts, spks,
                              hash_type=ht)
    if my_hash == unhex(inter["sigHash"]):
        ok_sh += 1
    else:
        print(f"sighash FAIL in{idx} ht={ht}: got {my_hash.hex()[:32]}")
    # witness reproduction: sign sigHash with the tweaked privkey
    tweaked = unhex(inter["tweakedPrivkey"])
    my_sig = _ss(unhex(inter["sigHash"]), tweaked, bytes(32))
    want_sig = exp["witness"][0]
    want64 = unhex(want_sig[:-2]) if ht != 0 else unhex(want_sig)
    if my_sig == want64:
        ok_wit += 1
    else:
        print(f"witness FAIL in{idx} ht={ht}")
print(f"BIP-341 sighash: {ok_sh}/{tot} sigHash reproduced; "
      f"witness sigs {ok_wit}/{tot}")
fails += (tot - ok_sh) + (tot - ok_wit)

print("RESULT:", "PASS" if fails == 0 else f"{fails} FAILURES")
sys.exit(0 if fails == 0 else 1)
