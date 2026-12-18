#!/usr/bin/env python3
"""Probe: lock down BIP-341 sigmsg serialization details empirically
against the wallet-test-vectors keyPathSpending intermediaries."""
import hashlib
import json
import struct
import sys

sys.path.insert(0, "/home/z/my-project/ecyc-one/l1ops")
from btctap import tagged_hash, unhex


def parse_tx(raw):
    """Minimal BTC tx parser -> (version, inputs, outputs, locktime).
    inputs: [(txid_le32B, vout, seq)], outputs: [(spk, amount)]."""
    r = raw
    pos = 0

    def rd(n):
        nonlocal pos
        b = r[pos:pos + n]
        pos += n
        return b

    def rd_varint():
        nonlocal pos
        first = r[pos]
        pos += 1
        if first < 253:
            return first
        if first == 253:
            v = struct.unpack("<H", r[pos:pos + 2])[0]; pos += 2
        elif first == 254:
            v = struct.unpack("<I", r[pos:pos + 4])[0]; pos += 4
        else:
            v = struct.unpack("<Q", r[pos:pos + 8])[0]; pos += 8
        return v

    version = struct.unpack("<i", rd(4))[0]
    if r[pos:pos + 2] == b"\x00\x00":  # marker+flag (segwit)
        rd(2)
    n_in = rd_varint()
    inputs = []
    for _ in range(n_in):
        txid = rd(32)
        vout = struct.unpack("<I", rd(4))[0]
        sl = rd_varint()
        rd(sl)
        seq = struct.unpack("<I", rd(4))[0]
        inputs.append((txid, vout, seq))
    n_out = rd_varint()
    outputs = []
    for _ in range(n_out):
        amt = struct.unpack("<Q", rd(8))[0]
        sl = rd_varint()
        outputs.append((rd(sl), amt))
    if pos != len(r):
        # witness present in a signed tx: skip (we parse unsigned form)
        pass
    locktime = struct.unpack("<I", rd(4))[0]
    return version, inputs, outputs, locktime


wt = json.load(open("/home/z/my-project/ecyc-one/l1ops/btc-vectors/wallet-test-vectors.json"))
kp = wt["keyPathSpending"][0]
ver, inputs, outputs, locktime = parse_tx(unhex(kp["given"]["rawUnsignedTx"]))
utxos = kp["given"]["utxosSpent"]
inter = kp["intermediary"]
print("tx: version", ver, "locktime", locktime,
      "inputs", len(inputs), "outputs", len(outputs))

def ser_prevouts():
    b = b""
    for txid, vout, _ in inputs:
        b += txid + struct.pack("<I", vout)
    return b

def ser_amounts():
    return b"".join(struct.pack("<Q", u["amountSats"]) for u in utxos)

def ser_spks():
    b = b""
    for u in utxos:
        s = unhex(u["scriptPubKey"])
        b += bytes([len(s)]) + s   # compact-size (all < 253 here)
    return b

def ser_seqs():
    return b"".join(struct.pack("<I", s) for _, _, s in inputs)

def ser_outputs(sel=None):
    b = b""
    for spk, amt in (outputs if sel is None else sel):
        b += struct.pack("<Q", amt) + bytes([len(spk)]) + spk
    return b

for name, data, want in [
    ("prevouts", ser_prevouts(), inter["hashPrevouts"]),
    ("amounts", ser_amounts(), inter["hashAmounts"]),
    ("scriptpubkeys", ser_spks(), inter["hashScriptPubkeys"]),
    ("sequences", ser_seqs(), inter["hashSequences"]),
    ("outputs", ser_outputs(), inter["hashOutputs"]),
]:
    th = tagged_hash(f"TapSighash/{name}", data).hex()
    sh = hashlib.sha256(data).hexdigest()
    print(f"{name:14s} tagged={th == want} plain={sh == want}")

# how many bytes is the sigMsg for input 0, and what is its tail?
sm0 = unhex(kp["inputSpending"][0]["intermediary"]["sigMsg"])
print("sigMsg0 len:", len(sm0), "tail 4:", sm0[-4:].hex())
expect_len = 1 + 1 + 4 + 4 + 4 * 32 + 32 + 36 + 4
print("candidate len (spend,ht,ver,lt,4xhash,outs,outpoint,ht4):", expect_len)
