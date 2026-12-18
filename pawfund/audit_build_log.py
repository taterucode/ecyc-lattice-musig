#!/usr/bin/env python3
"""Audit the attached Lean build log (build-all.txt) and map its
certified modules to the PawFund fundraising system components.

The attached build is the full ECyc-SIS/DLog verification suite:
522 modules, kernel declaration audit, mathlib pin. This script:
  1. parses the log: module count, namespace histogram, constants/
     theorem totals, toolchain + mathlib pin, the PASS line;
  2. validates internal consistency (audit lines vs the declared
     totals; PASS presence; absence of errors/sorries);
  3. maps each top-level namespace family to the component of the
     fundraising system it certifies;
  4. emits build_audit.json for the findings report.
"""
import json
import re
import sys
from collections import Counter

LOG = "/home/z/my-project/upload/build-all.txt"

def main():
    lines = open(LOG, encoding="utf-8", errors="replace").read().splitlines()
    header = {}
    header["mathlib_pin"] = next((l.strip() for l in lines if l.startswith("mathlib ")), None)
    m = re.search(r"Lean \(version ([^,]+), x86_64", "\n".join(lines[:5]))
    header["lean_version"] = m.group(1) if m else None
    m = re.search(r"Building (\d+) modules with (\d+) process", "\n".join(lines[:5]))
    header["modules_declared"] = int(m.group(1)) if m else None
    header["processes"] = int(m.group(2)) if m else None

    audit_re = re.compile(r"Module audit (\S+) (\d+) constants (\d+) theorem entries")
    audits = []
    for l in lines:
        mm = audit_re.match(l)
        if mm:
            audits.append((mm.group(1), int(mm.group(2)), int(mm.group(3))))
    ns = Counter()
    const_total = thm_total = 0
    for name, c, t in audits:
        ns[name.split(".")[0]] += 1
        const_total += c
        thm_total += t
    finals = [l for l in lines if l.startswith("Kernel declaration audit")]
    m = re.search(r"Kernel declaration audit (passed|FAILED) for (\d+) modules, (\d+) constants, (\d+) theorem entries", finals[-1] if finals else "")
    verdict = {
        "verdict": m.group(1) if m else None,
        "modules": int(m.group(2)) if m else None,
        "constants": int(m.group(3)) if m else None,
        "theorems": int(m.group(4)) if m else None,
    }
    pass_line = next((l for l in lines if l.startswith("PASS")), None)

    bad = [l for l in lines if re.search(r"\b(error|sorry|warning)\b", l, re.I)
           and "audit" not in l]
    # consistency
    ok_mods = verdict["modules"] == header["modules_declared"] == len(audits)
    ok_consts = verdict["constants"] == const_total
    ok_thms = verdict["theorems"] == thm_total

    # module->component mapping (top-level namespaces of the build)
    mapping = {
        "DLog": ("discrete-log machinery of the ECyc-SIS anchor: the "
                 "endomorphism/lattice structure theorems the SIS "
                 "verifier's zero-wrap proof rests on", ns.get("DLog", 0)),
        "ECIdentity": ("elliptic-curve identity layer: duplication "
                       "formulae, jet heights, Tate chains — the "
                       "certified algebra under the L1's committee "
                       "signature scheme", ns.get("ECIdentity", 0)),
        "ECSolve": ("the certified solver core: height machinery, HKZ/"
                    "LLL reductions, shortest-vector programs, the "
                    "chamber-extraction verifier the btc-port "
                    "differential-tests against", ns.get("ECSolve", 0)),
    }
    out = {
        "build_log": LOG,
        "header": header,
        "audit_lines": len(audits),
        "namespace_histogram": dict(ns),
        "summed_constants": const_total,
        "summed_theorem_entries": thm_total,
        "kernel_verdict": verdict,
        "final_pass_line": pass_line,
        "consistency": {
            "modules_declared_equals_audited": ok_mods,
            "constants_sum_matches": ok_consts,
            "theorems_sum_matches": ok_thms,
            "no_error_or_sorry_lines": len(bad) == 0,
            "suspicious_lines": bad[:5],
        },
        "component_map": mapping,
    }
    dst = "/home/z/my-project/ecyc-one/pawfund/artifacts/build_audit.json"
    json.dump(out, open(dst, "w"), indent=1)
    print(json.dumps(out, indent=1)[:2600])
    print("->", dst)
    if not (ok_mods and ok_consts and ok_thms and verdict["verdict"] == "passed"):
        sys.exit(1)

if __name__ == "__main__":
    main()
