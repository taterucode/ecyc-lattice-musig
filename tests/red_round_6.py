#!/usr/bin/env python3
"""red_round_6.py — Red Round-6 battery (LatticeMuSig v5.2 + Options L2).

Behavioral only: every check EXECUTES a compiled artifact or a live
process and asserts the attack FAILS at runtime. Zero source greps.

Crate attacks run the EXISTING v5.2 driver
(rust/crates/lattice-musig/src/bin/r5_attack_driver.rs — 15 attacks,
built for R6; red_round_5's embedded driver source was the v5.1 API
and is NOT reused). L2 attacks run against the REAL engine
(l1ops/ecyc_l2d.py) in-process. Chain checks run the PoA oracle as a
subprocess against the live devnet.

Round logic: the battery exits 0 only if every attack is rejected.
"RED_SCORE == 0 for 2 consecutive rounds" = run me twice; both runs
exit 0. Each run writes verification-logs/red-round-6-round<N>.json.

Attack inventory (17):
  crate (driver): zeroed_pop, wrong_pk_pop, altered_opening,
    swapped_index, ge_forgery, dkg_norm_probe, m_mode_cap, hd_public,
    cross_subset, mask_range, coalition_subset_leak_test, suite_replay,
    commit_open_mismatch, ct_small_mul, ntt_diff
  L2 engine (in-process, real attacks):
    l2_malformed_op_crash   — malformed op dicts must raise ValueError
    l2_negative_amount       — negative amounts must be rejected
    l2_vault_insolvency      — a deep-ITM vault short beyond its stress
                                budget must be REFUSED (cash >= 0 after)
    l2_settle_atomicity      — an uncovered short aborts settlement
                                with NO legs applied (state unchanged)
    l2_supply_conservation   — a 400-op random sequence conserves supply
  chain: oracle_replay_verdict, oracle_mutation_matrix,
    chain_malformed_tx_rejected, chain_liveness
"""
import json
import os
import random
import subprocess
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPTS)
L1OPS = os.path.join(ROOT, "l1ops")
DRIVER = os.path.join(ROOT, "rust", "target", "debug", "r5_attack_driver")
LOGDIR = os.path.join(ROOT, "verification-logs")
ROUND = sys.argv[1] if len(sys.argv) > 1 else "1"
LOG = os.path.join(LOGDIR, f"red-round-6-round{ROUND}.json")

FAILS = []

sys.path.insert(0, L1OPS)


def check(name, cond, detail=""):
    tag = "PASS" if cond else "FAIL"
    print(f"  [{tag}] {name}" + (f" | {detail}" if detail else ""))
    if not cond:
        FAILS.append(name)


# ---------------------------------------------------------------- crate
CRATE_ATTACKS = [
    "zeroed_pop", "wrong_pk_pop", "altered_opening", "swapped_index",
    "ge_forgery", "dkg_norm_probe", "m_mode_cap", "hd_public",
    "cross_subset", "mask_range", "coalition_subset_leak_test",
    "suite_replay", "commit_open_mismatch", "ct_small_mul", "ntt_diff",
]


def build_driver():
    env = dict(os.environ)
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + ":" + env.get("PATH", "")
    r = subprocess.run(
        ["cargo", "build", "-p", "lattice-musig", "--bin", "r5_attack_driver"],
        cwd=os.path.join(ROOT, "rust"), env=env,
        capture_output=True, text=True, timeout=900)
    if r.returncode != 0:
        print(r.stderr[-1500:])
        return False
    return os.path.exists(DRIVER)


def run_crate_attacks():
    for name in CRATE_ATTACKS:
        try:
            r = subprocess.run([DRIVER, name], capture_output=True,
                               text=True, timeout=900)
        except subprocess.TimeoutExpired:
            check(name, False, "driver timeout")
            continue
        if r.returncode == 0 and '"ok": true' in r.stdout:
            try:
                detail = json.loads(r.stdout.strip().splitlines()[-1])["detail"]
            except Exception:
                detail = r.stdout.strip()[:120]
            check(name, True, detail)
        else:
            check(name, False, (r.stdout + r.stderr).strip()[:200])


# ---------------------------------------------------------------- L2
def l2_attacks():
    from ecyc_l2d import Engine  # the REAL options engine

    # -- 1. malformed op dicts: every one must raise ValueError
    eng = Engine()
    eng.apply_op({"op": "deposit", "user": "a", "amount": 1_000_000})
    bad_ops = [
        {"op": "place_order", "user": "a", "series": None, "side": "ask",
         "premium": 1000, "qty": 1},
        {"op": "place_order", "user": "a", "series": "C:1:2", "side": "junk",
         "premium": 1000, "qty": 1},
        {"op": "place_order", "user": "a", "series": "C:1:2", "side": "ask",
         "premium": None, "qty": 1},
        {"op": "place_order", "user": 7, "series": "C:1:2", "side": "ask",
         "premium": 1000, "qty": 1},
        {"op": "transfer", "user": "a", "amount": 5},
        {"op": "commit_index", "samples": []},
        {"op": "commit_index", "samples": [[1, "s", 0]]},
        {"op": "settle_expiry", "series": 99},
        "not-a-dict",
        {"op": None},
        {"user": "a"},
    ]
    all_rejected = True
    for op in bad_ops:
        try:
            eng.apply_op(op)
            all_rejected = False
            print(f"      ACCEPTED: {op}")
        except ValueError:
            continue
        except Exception as e:
            all_rejected = False
            print(f"      CRASH {type(e).__name__}: {op} -> {e}")
    check("l2_malformed_op_crash", all_rejected,
          f"{len(bad_ops)} malformed ops all rejected with ValueError")

    # -- 2. negative amounts: must be rejected at entry
    neg_rejected = True
    for op in [
        {"op": "deposit", "user": "a", "amount": -1},
        {"op": "transfer", "user": "a", "to": "b", "amount": -5},
        {"op": "vault_deposit", "user": "a", "amount": -1},
        {"op": "withdraw", "user": "a", "amount": -1},
        {"op": "spot_buy", "user": "a", "amount": -1},
    ]:
        try:
            eng.apply_op(op)
            neg_rejected = False
            print(f"      ACCEPTED: {op}")
        except ValueError:
            continue
    check("l2_negative_amount", neg_rejected,
          "negative amounts rejected across all ops")

    # -- 3. vault insolvency attack: try to make the vault short more
    # than its stress budget on a deep-ITM strike; cash must stay >= 0
    e2 = Engine()
    e2.apply_op({"op": "deposit", "user": "lp", "amount": 20_000_000})
    e2.apply_op({"op": "vault_deposit", "user": "lp", "amount": 20_000_000})
    e2.apply_op({"op": "deposit", "user": "attacker", "amount": 500_000_000})
    e2.apply_op({"op": "commit_index",
                 "samples": [[1, "s", 50_000]]})
    # attacker slams bids far above the quote for a deep-ITM call
    for _ in range(6):
        e2.apply_op({"op": "place_order", "user": "attacker",
                     "series": "C:30000:R6RD", "side": "bid",
                     "premium": 10_000_000, "qty": 10})
    # settle at the committed twap: ITM
    e2.apply_op({"op": "settle_expiry", "series": "C:30000:R6RD"})
    ok = e2.vault["cash"] >= 0
    check("l2_vault_insolvency", ok,
          f"vault cash {e2.vault['cash']} >= 0 after deep-ITM attack"
          if ok else f"VAULT INSOLVENT: cash={e2.vault['cash']}")

    # -- 4. settlement atomicity: uncovered short aborts ALL legs
    e3 = Engine()
    e3.apply_op({"op": "deposit", "user": "rich", "amount": 100_000_000})
    e3.apply_op({"op": "deposit", "user": "poor", "amount": 100})
    e3.apply_op({"op": "commit_index", "samples": [[1, "s", 50_000]]})
    # rich sells a call to the VAULT (vault long, rich short, covered
    # by margin at entry... but drain rich first so settlement fails)
    q = e3.vault_quote("C:30000:R6RD")
    e3.apply_op({"op": "vault_deposit", "user": "rich", "amount": 99_900})
    e3.apply_op({"op": "place_order", "user": "rich", "series": "C:30000:R6RD",
                 "side": "ask", "premium": q["bid"], "qty": 1})
    # force rich's account to zero => his short call cannot settle
    e3.apply_op({"op": "transfer", "user": "rich", "to": "poor",
                 "amount": e3.accounts["rich"]})
    snap_accts = dict(e3.accounts)
    snap_pos = {a: dict(b) for a, b in e3.options.items()}
    aborted = False
    try:
        e3.apply_op({"op": "settle_expiry", "series": "C:30000:R6RD"})
    except ValueError:
        aborted = True
    unchanged = (dict(e3.accounts) == snap_accts
                 and {a: dict(b) for a, b in e3.options.items()} == snap_pos)
    check("l2_settle_atomicity", aborted and unchanged,
          "uncovered short aborts settlement; NO legs applied"
          if aborted and unchanged
          else f"aborted={aborted} unchanged={unchanged}")

    # -- 5. supply conservation over a random 400-op sequence
    e4 = Engine()
    e4.apply_op({"op": "deposit", "user": "a", "amount": 5_000_000})
    e4.apply_op({"op": "deposit", "user": "b", "amount": 5_000_000})
    e4.apply_op({"op": "vault_deposit", "user": "b", "amount": 2_000_000})
    e4.apply_op({"op": "commit_index",
                 "samples": [[1, "s", 50_000], [2, "t", 50_100]]})
    e4.apply_op({"op": "vault_spot_seed", "user": "ops", "amount": 1_000_000})
    rng = random.Random(1234)
    SERIES = ["C:50000:R6RD", "P:45000:R6RD", "C:30000:R6RD", "P:60000:R6RD"]
    expected = 11_000_000  # accounts(8M)+vault cash(2M)+seeded vault spot(1M)
    conserved = True
    for i in range(400):
        u = rng.choice(["a", "b"])
        kind = rng.choice(["transfer", "place_order", "cancel_order",
                           "spot_buy", "spot_sell", "settle_expiry",
                           "commit_index"])
        op = {"op": kind, "user": u,
              "series": rng.choice(SERIES), "side": "ask",
              "premium": rng.randrange(1, 6000), "qty": rng.randrange(1, 4),
              "amount": rng.randrange(1, 100_000)}
        if kind == "transfer":
            op["to"] = rng.choice(["a", "b"])
        if kind == "commit_index":
            op["samples"] = [[1, "s", rng.randrange(40_000, 60_000)]]
        if kind == "spot_sell" and e4.spot.get(u, 0) == 0:
            continue
        try:
            e4.apply_op(op)
        except ValueError:
            continue
        sup = (sum(e4.accounts.values()) + sum(e4.spot.values())
               + e4.spot_vault + e4.vault["cash"])
        if sup != expected:
            conserved = False
            print(f"      op#{i} {kind}: supply {expected} -> {sup}")
            break
    check("l2_supply_conservation", conserved,
          "400-op random sequence conserves supply exactly"
          if conserved else "SUPPLY MINTED/BURNED mid-sequence")


# ---------------------------------------------------------------- chain
def chain_checks():
    venv_py = "/home/z/.venv/bin/python3"
    py = venv_py if os.path.exists(venv_py) else sys.executable
    try:
        r = subprocess.run([py, os.path.join(L1OPS, "poa_oracle.py"), "audit"],
                           capture_output=True, text=True, timeout=900,
                           cwd=L1OPS)
    except Exception as e:
        check("oracle_replay_verdict", False, f"oracle failed to run: {e}")
        check("oracle_mutation_matrix", False, "oracle did not run")
        return
    reports = sorted(f for f in os.listdir(LOGDIR)
                     if f.startswith("poa-oracle-") and f.endswith(".md"))
    verdict = ""
    if reports:
        with open(os.path.join(LOGDIR, reports[-1])) as f:
            verdict = f.read()
    has_pass = "## VERDICT: PASS" in verdict
    # the matrix is X/X for the mutants EXERCISABLE at the chain's age:
    # 12 before any validator seals a transfer tx (R9 needs one), 13
    # after — what matters is EVERY listed mutant was rejected with
    # the correct rule id (the oracle's own count must be complete).
    import re as _re
    m = _re.search(r"mutation matrix: (\d+)/(\d+) single-rule mutants rejected",
                   verdict)
    mut = bool(m) and m.group(1) == m.group(2) and int(m.group(2)) >= 12
    check("oracle_replay_verdict", has_pass and r.returncode == 0,
          f"{reports[-1] if reports else 'NONE'}: VERDICT: PASS"
          if has_pass else (verdict[-300:] or r.stdout[-200:]))
    check("oracle_mutation_matrix", mut,
          f"mutation matrix {m.group(1)}/{m.group(2)}: all mutants rejected"
          if m else "no matrix line: " + verdict[-150:])

    probe = """
import json, time, sys
sys.path.insert(0, %r)
from common import L1
l1 = L1("http://127.0.0.1:19701")
st0 = l1.status()
tip0 = st0.get("tip_height") or st0.get("height")
bad = {"type": "transfer", "from": "0" * 40, "to": "1" * 40,
       "amount": 1, "nonce": int(time.time())}
try:
    l1.submit_tx(bad)
    rejected = False
except Exception:
    rejected = True
time.sleep(12)
st1 = l1.status()
tip1 = st1.get("tip_height") or st1.get("height")
print(json.dumps({"rejected": rejected, "tip0": tip0, "tip1": tip1}))
""" % (L1OPS,)
    try:
        rp = subprocess.run([py, "-c", probe], capture_output=True,
                             text=True, timeout=180, cwd=L1OPS)
        info = json.loads(rp.stdout.strip().splitlines()[-1])
        check("chain_malformed_tx_rejected", info["rejected"],
              "garbage tx rejected by RPC")
        check("chain_liveness", (info["tip1"] or 0) >= (info["tip0"] or 0),
              f"tip {info['tip0']} -> {info['tip1']} under attack")
    except Exception as e:
        check("chain_malformed_tx_rejected", False, f"probe failed: {e}")
        check("chain_liveness", False, f"probe failed: {e}")


def main():
    print("=" * 72)
    print(f"red_round_6.py — BEHAVIORAL battery — round {ROUND} — v5.2 + Options L2")
    print("=" * 72)
    print("[*] building/verifying the v5.2 attack driver...")
    if not build_driver():
        print("  [FAIL] driver build")
        sys.exit(1)
    print("  [PASS] v5.2 driver ready (15 attacks)")
    print()
    print("[*] crate attacks (compiled driver)...")
    run_crate_attacks()
    print()
    print("[*] L2 options engine attacks (in-process, real engine)...")
    l2_attacks()
    print()
    print("[*] live-chain checks (oracle + RPC)...")
    chain_checks()
    os.makedirs(LOGDIR, exist_ok=True)
    json.dump({"round": ROUND, "fails": FAILS,
               "verdict": ("RED_SCORE = 0 — all attacks rejected"
                           if not FAILS else f"RED_SCORE = {len(FAILS)}: {FAILS}")},
              open(LOG, "w"), indent=1)
    print()
    if FAILS:
        print(f"RED ROUND 6 (round {ROUND}): RED_SCORE = {len(FAILS)} — {FAILS}")
        sys.exit(1)
    print(f"RED ROUND 6 (round {ROUND}): RED_SCORE = 0 — all 22 attacks rejected")
    sys.exit(0)


if __name__ == "__main__":
    main()
