#!/usr/bin/env python3
"""Black-box tamper fuzz for the ECyc-SIS C++ verifier.

Takes a valid v3 transcript (btc-port/v3_live_deploy.json), mutates the
signature / public key / challenge fields at random, and checks that the
standalone Bitcoin-Core-style verifier rejects every mutation.

  - 1 control run (unmodified transcript) must ACCEPT
  - N mutated transcripts must all be REJECTED

Exit 0 only if the control accepts and every tampered case is rejected.
"""
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFY = ROOT / "btc-port" / "ecyc_sis_verify"
GOOD = ROOT / "btc-port" / "v3_live_deploy.json"

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
rng = random.Random(0xEC0C)  # deterministic fuzz corpus


def run_verify(payload: dict, tag: str) -> bool:
    """Run the C++ verifier on a transcript; True iff ACCEPT."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(payload, f, separators=(",", ":"))
        name = f.name
    out = subprocess.run([str(VERIFY), "verify", name],
                        capture_output=True, text=True, timeout=60)
    Path(name).unlink()
    accepted = "ACCEPT" in out.stdout
    print(f"  {tag:34s} -> {'ACCEPT' if accepted else 'reject'}")
    return accepted


def main() -> int:
    good = json.loads(GOOD.read_text())
    ell, d = len(good["z"]), len(good["z"][0])

    print(f"== control (unmodified transcript) ==")
    if not run_verify(good, "control"):
        print("FAIL: control transcript did not verify")
        return 1

    print(f"== {N} tampered transcripts (deterministic seed 0xECYC) ==")
    rejected = 0
    classes = {}
    for i in range(N):
        t = json.loads(json.dumps(good))  # deep copy
        cls = rng.choice(["z-coeff", "z-coeff", "z-zero-row", "z-overflow",
                          "pk", "r_hi", "context"])
        classes[cls] = classes.get(cls, 0) + 1
        if cls == "z-coeff":
            r, c = rng.randrange(ell), rng.randrange(d)
            t["z"][r][c] = rng.randrange(-32768, 32768)
        elif cls == "z-zero-row":
            t["z"][rng.randrange(ell)] = [0] * d
        elif cls == "z-overflow":
            r, c = rng.randrange(ell), rng.randrange(d)
            t["z"][r][c] = rng.choice([-33000, 33000, 2**31 - 1, -(2**31)])
        elif cls == "pk":
            pi = rng.randrange(len(t["pk"]))
            t["pk"][pi] = json.loads(json.dumps(t["pk"][pi]))
            if isinstance(t["pk"][pi], list):
                flat = t["pk"][pi]
                while flat and isinstance(flat[0], list):
                    flat = flat[rng.randrange(len(flat))]
                if isinstance(flat, list) and flat:
                    flat[rng.randrange(len(flat))] += rng.choice([-1, 1, 7777])
        elif cls == "r_hi":
            if isinstance(t["r_hi"], list):
                flat = t["r_hi"]
                while isinstance(flat[0], list):
                    flat = flat[rng.randrange(len(flat))]
                flat[rng.randrange(len(flat))] += rng.choice([-1, 1])
            else:
                t["r_hi"] = (t["r_hi"] + 1) % max(t["q"], 2)
        elif cls == "context":
            t["context"] = t["context"] + "x"  # different Fiat-Shamir transcript

        if not run_verify(t, f"case {i:3d} [{cls}]"):
            rejected += 1

    print(f"== summary ==")
    print(f"tampered rejected : {rejected}/{N}")
    print(f"mutation classes  : {classes}")
    if rejected == N:
        print("RESULT: PASS — every tampered transcript rejected")
        return 0
    print(f"RESULT: FAIL — {N - rejected} tampered transcript(s) ACCEPTED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
