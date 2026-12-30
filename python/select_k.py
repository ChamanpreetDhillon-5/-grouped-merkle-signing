"""Selects the group size k from a few timings and compares it with the measured best k.
Usage: python select_k.py results/summary.json (written by analyze.py)"""
import json
import math
import sys

import numpy as np


def select(s, sig=2420, m=512, timings=None):
    """Selects k from timings of 64 records and compares it with the measured best k.
    timings: summary of the system whose timings are used (default: the same system)."""
    lg = math.log2
    e = {int(a): {int(k): t for k, t in x.items()} for a, x in s["e4"].items()}
    whole = lambda m, k: min(e[m][k]["verify_whole"], e[m][k]["verify_whole_batched"])
    audit = lambda m, k: e[m][k]["verify_audit"]
    o = {int(k): t for k, t in (timings or s)["e4"]["64"].items()}
    whole64 = lambda k: min(o[k]["verify_whole"], o[k]["verify_whole_batched"])
    proof = lambda k: 32 * (2 * lg(64 * k) + 9)
    size = lambda k: (32 * m + m / k * proof(k) + sig, 32 * k + proof(k) + 32 * lg(m / k) + sig)
    parts = lambda m, k: [128 * k, m / k * (2 * lg(64 * k) + 4), 1]     # the last one is the same for every k
    solve = lambda a, y: np.linalg.lstsq(np.array(a) / np.array(y)[:, None], np.ones(len(y)), rcond=None)[0]
    c = solve([parts(64, k) for k in (1, 4, 16, 32)], [whole64(k) for k in (1, 4, 16, 32)])
    points = lambda k: 128 * k + 2 * lg(64 * k) + 4 + k
    d = solve([[points(k), 1] for k in (1, 8, 64)], [o[k]["verify_audit"] for k in (1, 8, 64)])
    assert c[0] > 0 and c[1] > 0 and d[0] > 0
    ks = [2**i for i in range(10)]
    hits, regret, fixed = 0, [], {k: 0 for k in ks}
    rates, audits = (1, 2, 5, 10, 20, 50, 100, 1000), (0, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000)
    for b in rates:
        for a in audits:
            send = {k: 8 / 1000 / b * (size(k)[0] + a * size(k)[1]) for k in ks}
            true = {k: whole(m, k) + a * audit(m, k) + send[k] for k in ks}
            guess = {k: c[0] * parts(m, k)[0] + c[1] * parts(m, k)[1] + a * (d[0] * points(k) + d[1]) + send[k]
                     for k in ks}
            pick, best = min(ks, key=guess.get), min(ks, key=true.get)
            hits += pick == best
            regret.append(true[pick] / true[best] - 1)
            for k in ks:
                fixed[k] = max(fixed[k], true[k] / true[best] - 1)
    return len(rates) * len(audits), hits, 100 * max(regret), 100 * fixed[8]


if __name__ == "__main__":
    n, hits, regret, fixed = select(json.load(open(sys.argv[1], encoding="utf8")))
    print(f"measured optimum found in {hits} of {n} cases, at most {regret:.1f}% slower otherwise")
    print(f"k = 8 in all cases: up to {1 + fixed / 100:.1f} times the optimum")
