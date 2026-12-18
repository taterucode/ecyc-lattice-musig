#!/usr/bin/env python3
"""Seed the cargo-fuzz corpora with realistic frames from the live
protocol (a POST /rpc body, a health probe, real testnet4 headers, a
real raw Bitcoin tx, merkle-proof JSON) so the campaign starts inside
the grammar instead of re-discovering it from zero."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
T4 = "000000200c12f1bcc580b8db8a5922cceeef33abeffa070c29333e55efae971a00000000a2237b9f63b01cec1804eb184ed5edc543e6c4fe8b1fb8bf6fab81de71bc95e00e151b6bffff001d0cacd3f3"
T4_GENESIS = "0100000000000000000000000000000000000000000000000000000000000000000000004e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a046f3566ffff001dbb0c7817"

# a minimal real-shaped legacy Bitcoin tx (from the spv unit test)
legacy_tx = bytes.fromhex(
    "01000000"            # version
    "01"                  # 1 input
    + "00" * 32           # prev txid
    + "ffffffff"          # vout
    + "00"                # script length
    + "ffffffff"          # sequence
    + "01"                # 1 output
    + "404b4c0000000000"  # 50,000,000 sats
    + "00"                # script length
    + "00000000"          # locktime
)

seeds = {
    "http_frame": [
        b"POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 43\r\n\r\n"
        b'{"method": "ping", "params": {}, "id": 1}',
        b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"POST /rpc HTTP/1.1\r\nContent-Length: -1\r\nX: \xff\xfe\r\n\r\n",
        b"POST /rpc HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n",
        b"GARBAGE\r\n\r\n",
        b"POST /rpc HTTP/1.1\r\nContent-Length: 4\r\n\r\n{\"a\"",
    ],
    "hex_parsers": [
        T4.encode(),
        T4_GENESIS.encode(),
        b"ff" * 80,
        b"00" * 32,
        b"zz" * 32,
        b"0123456789abcdef",
    ],
    "raw_tx_varints": [
        legacy_tx,
        b"\xfd\x00\x00",   # truncated varint
        b"\xff" * 20,       # maximal varint prefix, short body
        bytes([1, 0x02]) + b"\x00" * 64,
    ],
    "tx_block_json": [
        json.dumps({"body": {"type": "transfer", "from": "a", "to": "b",
                             "amount": 5},
                    "sig": {"pk": [[0] * 256] * 3,
                            "r_hi": [[0] * 256] * 3,
                            "z": [[0] * 256] * 16}}).encode(),
        json.dumps({"method": "submit_tx", "params": {"tx": {}}}).encode(),
        b'{"body": "not an object", "sig": null}',
        b"\x00\x01\x02",
    ],
    "l2_merkle": [
        json.dumps({"merkle": ["ab" * 32, "cd" * 32]}).encode(),
        json.dumps({"merkle": []}).encode(),
        json.dumps({"merkle": "not-an-array"}).encode(),
    ],
}

for target, items in seeds.items():
    d = os.path.join(HERE, "corpus", target)
    os.makedirs(d, exist_ok=True)
    for i, item in enumerate(items):
        with open(os.path.join(d, f"seed{i}"), "wb") as fh:
            fh.write(item)
    print(f"{target}: {len(items)} seeds")
print("done")
