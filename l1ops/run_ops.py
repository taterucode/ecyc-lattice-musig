#!/usr/bin/env python3
"""Start the full ECyc One ops stack (bridge + L2 sequencer + gateway)
and keep them running. Idempotent: skips parts that are already up."""

import os
import signal
import subprocess
import sys
import time

import requests

L1OPS = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(L1OPS, "logs")


def alive(port):
    try:
        requests.get(f"http://127.0.0.1:{port}/", timeout=2)
        return True
    except Exception:
        return False


def rpc_alive(port):
    try:
        requests.get(f"http://127.0.0.1:{port}/status", timeout=2)
        return True
    except Exception:
        return False


def start(name, port, script):
    if rpc_alive(port):
        print(f"[run-ops] {name} already up on :{port}")
        return None
    logf = open(os.path.join(LOGS, f"{name}.log"), "ab")
    p = subprocess.Popen(
        [sys.executable, os.path.join(L1OPS, script)],
        stdout=logf, stderr=logf,
        start_new_session=True,
    )
    print(f"[run-ops] started {name} (pid {p.pid}) on :{port}")
    return p


def main():
    procs = []
    procs.append(start("bridge", 19850, "ecyc_bridge.py"))
    time.sleep(1)
    procs.append(start("l2d", 19900, "ecyc_l2d.py"))
    time.sleep(1)
    procs.append(start("gateway", 19999, "ecyc_gateway.py"))
    # wait for gateway
    for _ in range(20):
        try:
            requests.post(
                "http://127.0.0.1:19999/rpc",
                data='{"method":"status","params":{}}',
                timeout=3,
            ).raise_for_status()
            print("[run-ops] gateway healthy")
            break
        except Exception:
            time.sleep(1)
    print("[run-ops] stack: bridge :19850  l2d :19900  gateway :19999 (dashboard /)")


if __name__ == "__main__":
    main()
