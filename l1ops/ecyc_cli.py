#!/usr/bin/env python3
"""ECyc One CLI — the single-network command line.

Usage:
  ecyc status
  ecyc balance alice
  ecyc send alice bob 100000          (L1, slow+safe)
  ecyc send-l2 alice bob 50000        (L2, instant)
  ecyc deposit-address alice         (BTC testnet4 deposit)
  ecyc deposit-l2 alice 1000000
  ecyc swap alice 100000 buy_syn
  ecyc perp-open alice 500 2
  ecyc perp-close alice -500
  ecyc shield alice 100000
  ecyc attest alice                  (curve continuation)
  ecyc withdraw-l2 alice 100000
  ecyc withdraw-btc alice 50000
"""

import json
import sys

import requests

GW = "http://127.0.0.1:19999"


def call(method, **params):
    r = requests.post(
        GW + "/rpc",
        data=json.dumps({"method": method, "params": params}),
        timeout=30,
    )
    v = r.json()
    if not v.get("ok"):
        print("ERROR:", v.get("error"))
        sys.exit(1)
    return v["result"]


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("help", "-h", "--help"):
        print(__doc__)
        return
    cmd = a[0]
    if cmd == "status":
        out = call("status")
    elif cmd == "balance":
        out = call("balance", name=a[1])
    elif cmd == "send":
        out = call("send", **{"from": a[1], "to": a[2], "amount": int(a[3])})
    elif cmd == "send-l2":
        out = call("send_l2", **{"from": a[1], "to": a[2], "amount": int(a[3])})
    elif cmd == "deposit-address":
        out = call("deposit_btc", name=a[1])
    elif cmd == "claim-pegin":
        out = call("claim_pegin", name=a[1])
    elif cmd == "deposit-l2":
        out = call("deposit_l2", name=a[1], amount=int(a[2]))
    elif cmd == "withdraw-l2":
        out = call("withdraw_l2", name=a[1], amount=int(a[2]))
    elif cmd == "withdraw-btc":
        out = call("withdraw_btc", name=a[1], amount=int(a[2]))
    elif cmd == "swap":
        out = call("swap", name=a[1], amount=int(a[2]), direction=a[3])
    elif cmd == "perp-open":
        out = call("perp_open", name=a[1], qty=int(a[2]), leverage=int(a[3]) if len(a) > 3 else 2)
    elif cmd == "perp-close":
        out = call("perp_close", name=a[1], qty=int(a[2]))
    elif cmd == "shield":
        out = call("shield", name=a[1], amount=int(a[2]))
    elif cmd == "attest":
        out = call("attest", name=a[1])
    elif cmd == "attests":
        out = call("attests")
    elif cmd == "settle-l2-now":
        out = call("settle_l2_now")
    else:
        print("unknown command:", cmd)
        print(__doc__)
        sys.exit(2)
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
