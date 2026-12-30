"""Reads results/*.csv, writes results/summary.json and the figures.

Each value is the median over the repetitions of one run, and then the median
over the runs. `spread` is the largest relative distance between two runs.
"""
import glob
import json
import pathlib
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parent.parent
RES = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results"
FIG = ROOT / "figures"
FIG.mkdir(exist_ok=True)
if len(sys.argv) > 1:      # another computer: keep the figures of the paper
    FIG = RES / "figures"
    FIG.mkdir(exist_ok=True)
SIG = {"ECDSA-P256": 64, "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
HDR = {"S1": lambda m: (40 * m, 40), "S2": lambda m: (38, 38),
       "S3": lambda m: (38, 40), "S4": lambda m: (38, 40)}


def log2(x):
    return int(x).bit_length() - 1


def bp(n, k):
    return 32 * (2 * log2(n * k) + 9)


def model(s, n, m, k, sig):
    if s == "S1":
        one = 32 + bp(n, 1) + sig
        return m * one, one
    if s == "S2":
        return (32 * m + bp(n, m) + sig,) * 2
    return (32 * m + m // k * bp(n, k) + sig,
            32 * k + bp(n, k) + 32 * log2(m // k) + sig)


frames = [pd.read_csv(f).assign(run=f) for f in sorted(glob.glob(str(RES / "*_run*.csv")))]
raw = pd.concat(frames, ignore_index=True)
KEY = ["exp", "scheme", "strategy", "n", "m", "k", "op", "part"]
g = raw.groupby(KEY)
d = g.agg(us=("median_us", "median"), bytes=("bytes", "first"), runs=("run", "nunique"),
          lo=("median_us", "min"), hi=("median_us", "max"),
          iqr=("q3_us", "median")).reset_index()
d["spread"] = (d.hi - d.lo) / d.us


def ms(exp, strategy, m, k, op, part="total", scheme="ML-DSA-44", n=64):
    q = d[(d.exp == exp) & (d.strategy == strategy) & (d.m == m) & (d.k == k) & (d.op == op)
          & (d.part == part) & (d.scheme == scheme) & (d.n == n)]
    assert len(q) == 1, (exp, strategy, m, k, op, part, scheme, n, len(q))
    return float(q.us.iloc[0]) / 1000


# 1. The serialised size must equal the model plus header and index.
checked = 0
for r in d[d.op.isin(["create", "verify_audit"]) & (d.part == "total")].itertuples():
    whole, one = model(r.strategy, r.n, r.m, r.k, SIG[r.scheme])
    hw, ho = HDR[r.strategy](r.m)
    want = whole + hw if r.op == "create" else one + ho
    assert r.bytes == want, r
    checked += 1

out = {"runs": int(d.runs.max()), "size_rows_checked": checked}

# 2. Primitives.
out["prim"] = {f"{r.scheme}/{r.op}": r.us / 1000 for r in d[d.exp == "prim"].itertuples()}

# 3. E1: strategies and schemes at n = 64, m = 64.
SHAPE = [("S1", 1), ("S2", 64), ("S3", 1), ("S4", 8)]
OPS = ["create", "verify_whole", "verify_whole_batched", "verify_audit"]
out["e1"] = {sc: {s: {op: {p: ms("e1", s, 64, k, op, p, sc) for p in
                           ["range", "hash", "sig", "total"]} for op in OPS}
                  for s, k in SHAPE} for sc in SIG}

# E8: the same with ECDSA from OpenSSL (separate program and folder, see README).
extra = ROOT / "results_openssl"
if RES == ROOT / "results" and extra.exists():
    q = pd.concat([pd.read_csv(f).assign(run=f) for f in sorted(glob.glob(str(extra / "*_run*.csv")))])
    assert q.run.nunique() == 6
    for r in q[(q.exp == "e8") & q.op.isin(["create", "verify_audit"]) & (q.part == "total")].itertuples():
        sig = 64 if r.scheme == "ECDSA-OpenSSL" else SIG[r.scheme]
        i = 0 if r.op == "create" else 1
        assert r.bytes == model(r.strategy, r.n, r.m, r.k, sig)[i] + HDR[r.strategy](r.m)[i], r
    x = q[q.exp == "e8"].groupby(["scheme", "strategy", "op", "part"]).median_us
    out["e8"], t = {}, x.median() / 1000
    for (sc, s, op, p), y in t.items():
        out["e8"].setdefault(sc, {}).setdefault(s, {}).setdefault(op, {})[p] = float(y)
    w = ((x.max() - x.min()) / x.median()).xs("total", level="part")
    out["e8_spread"] = float(w.max())
    out["prim_openssl"] = {f"{sc}/{op}": float(y) for (sc, op), y in
                           q[q.exp == "prim"].groupby(["scheme", "op"]).median_us.median().items()}

# E9 and E10: joint proofs, and a Merkle root signed with BLS (separate folder, see README).
extra = ROOT / "results_joint"
if RES == ROOT / "results" and extra.exists():
    q = pd.concat([pd.read_csv(f).assign(run=f) for f in sorted(glob.glob(str(extra / "*_run*.csv")))])
    q = q[q.exp.isin(["e9", "e10"]) & (q.part == "total")]
    assert (q.groupby("exp").run.nunique() == 3).all()
    x = q.groupby(["exp", "scheme", "strategy", "m", "k", "op"])
    out["joint"] = {"/".join(map(str, i)): float(v) / 1000 for i, v in x.median_us.median().items()}
    out["joint_spread"] = {"/".join(map(str, i)): float((v.max() - v.min()) / v.median())
                           for i, v in x.median_us}
    out["joint_bytes"] = {"/".join(map(str, i)): int(v) for i, v in x.bytes.first().items()}

# E11: the same over TCP, with the meters in their own process.
extra = ROOT / "results_network"
if RES == ROOT / "results" and extra.exists():
    q = pd.concat([pd.read_csv(f).assign(run=f) for f in sorted(glob.glob(str(extra / "e11_run*.csv")))])
    assert q.run.nunique() == 3
    x = q.groupby(["k", "op"])
    out["network"] = {f"{k}/{op}": float(v) / 1000 for (k, op), v in x.median_us.median().items()}
    out["network_spread"] = {f"{k}/{op}": float((v.max() - v.min()) / v.median()) for (k, op), v in x.median_us}
    out["network_bytes"] = {str(k): int(v) for k, v in q.groupby("k").bytes.first().items()}

# 4. E4: group size.
ks = {m: [2**i for i in range(log2(m) + 1)] for m in (64, 512)}
have = {m: [k for k in ks[m] if len(d[(d.exp == "e4") & (d.m == m) & (d.k == k)])] for m in ks}
out["e4"] = {}
for m in ks:
    if have[m] != ks[m]:
        continue
    out["e4"][m] = {k: {op: ms("e4", "S4", m, k, op) for op in OPS} for k in ks[m]}


def best_ranges(cost, options, limit=20000):
    """For a = 0, 1, 2, ... returns [k, first a, last a] of the cheapest option."""
    a = np.arange(limit)
    table = np.array([cost(k)[0] + a * cost(k)[1] for k in options])
    win = table.argmin(axis=0)
    res = []
    for i, w in enumerate(win):
        if not res or res[-1][0] != options[w]:
            res.append([options[w], i, i])
        res[-1][2] = i
    if res:
        res[-1][2] = None
    return res


out["best_k"] = {}
for m in out["e4"]:
    e = out["e4"][m]
    # A batch with one proof (k = m) needs no batch verification.
    whole = {k: min(e[k]["verify_whole"], e[k]["verify_whole_batched"]) for k in e}
    out["best_k"][m] = {
        "data": best_ranges(lambda k: model("S4", 64, m, k, 2420), ks[m]),
        "time_batched": best_ranges(lambda k: (whole[k], e[k]["verify_audit"]), ks[m]),
        "time_one_by_one": best_ranges(
            lambda k: (e[k]["verify_whole"], e[k]["verify_audit"]), ks[m]),
    }
    link = {}
    for mbit in (0.1, 1, 10, 100, 1000):
        def cost(k):
            w, o = model("S4", 64, m, k, 2420)
            tx = 8 / (mbit * 1000)  # ms per byte
            return whole[k] + w * tx, e[k]["verify_audit"] + o * tx
        link[mbit] = {a: min(ks[m], key=lambda k: cost(k)[0] + a * cost(k)[1])
                      for a in (0, 1, 10, 100, 1000)}
    out["best_k"][m]["link"] = link

# 5. E6: separate proofs against one aggregated proof.
e6 = d[d.exp == "e6"]
out["e6"] = {op: {int(r.m): r.us / 1000 for r in e6[e6.op == op].itertuples()}
             for op in e6.op.unique()}

# 6. E2: scaling, and the share of the range proof in every measured case.
e2 = d[d.exp == "e2"]
if len(e2):
    out["e2"] = {f"{r.strategy}/{r.n}/{r.m}/{r.op}": r.us / 1000
                 for r in e2[e2.part == "total"].itertuples()}
pv = d[d.exp.isin(["e1", "e2", "e4"])].pivot_table(
    index=["exp", "scheme", "strategy", "n", "m", "k", "op"], columns="part", values="us")
pv["share"] = pv["range"] / pv["total"]
out["range_share"] = {op: {"min": float(x.share.min()), "at": str(x.share.idxmin()),
                           "median": float(x.share.median())}
                      for op, x in pv.groupby("op")}
out["below_half"] = [list(map(str, i)) + [round(v, 3)] for i, v in pv.share[pv.share < .5].items()]

if len(e2):
    c = pv.xs("e2", level="exp").xs("create", level="op").share
    out["share_create"] = {int(n): float(x.min()) for n, x in c.groupby("n")}

# E7: 512 records on 1 to 8 cores.
e7 = d[d.exp == "e7"]
if len(e7):
    out["e7"] = {}
    for r in e7.itertuples():
        op, cores = r.op.split("@")
        out["e7"].setdefault(op, {}).setdefault(int(r.k), {})[int(cores)] = r.us / 1000
    out["e7_spread"] = {op: float(e7[e7.op.str.startswith(op)].spread.max())
                        for op in ("create", "verify")}

# 7. Repeatability: distance between runs, and the main findings in every single run.
tot = d[(d.part == "total") | (d.exp == "e6")]
out["spread"] = {name: {"median": float(x.median()), "max": float(x.max())}
                 for name, x in (("main", tot[tot.exp.isin(["e1", "e4"])].spread),
                                 ("scaling", tot[tot.exp == "e2"].spread)) if len(x)}
x = tot[tot.exp.isin(["e1", "e2", "e4"])].spread
out["spread"]["all"] = {"median": float(x.median()), "max": float(x.max()),
                        "above_1": int((x > .01).sum()), "cases": len(x)}
out["per_run"] = []
for _, one in raw[raw.part == "total"].groupby(raw.run.str[-5]):  # e1_run<number>.csv
    def t(exp, strategy, m, k, op):
        q = one[(one.exp == exp) & (one.strategy == strategy) & (one.m == m) & (one.k == k)
                & (one.op == op) & (one.scheme == "ML-DSA-44") & (one.n == 64)]
        return float(q.median_us.iloc[0]) if len(q) == 1 else None
    if t("e4", "S4", 512, 512, "verify_audit") is None:
        continue
    r = {"rank": {op: sorted((x for x, _ in SHAPE),
                             key=lambda x: t("e1", x, 64, dict(SHAPE)[x], op)) for op in OPS[:3]}}
    for m in (64, 512):
        cost = {k: (min(t("e4", "S4", m, k, "verify_whole"),
                        t("e4", "S4", m, k, "verify_whole_batched")),
                    t("e4", "S4", m, k, "verify_audit")) for k in ks[m]}
        r[m] = best_ranges(cost.get, ks[m])
    out["per_run"].append(r)
(RES / "summary.json").write_text(json.dumps(out, indent=1))

# Figures: the Springer text block is 4.6 inches wide.
INK, MUTED, GRID = "#191919", "#555555", "#dddddd"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
plt.rcParams.update({
    "font.family": "Times New Roman", "font.size": 8, "axes.edgecolor": MUTED,
    "axes.labelcolor": INK, "text.color": INK, "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": .6,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": .5, "axes.axisbelow": True,
    "lines.linewidth": 1.5, "lines.markersize": 4.5, "savefig.dpi": 400, "pdf.fonttype": 42,
})


def pow2_axis(ax, vals):
    ax.set_xscale("log", base=2)
    ax.set_xticks(vals, [str(v) for v in vals])
    ax.minorticks_off()


if 512 in out["e4"]:
    fig, axes = plt.subplots(1, 2, figsize=(4.6, 1.8))
    for ax, m, tag in zip(axes, (64, 512), "ab"):
        e = out["e4"][m]
        for op, c, mk, lab in [("verify_whole", BLUE, "o", "Whole batch, one by one"),
                               ("verify_whole_batched", ORANGE, "s", "Whole batch, batched"),
                               ("verify_audit", AQUA, "^", "One audited record")]:
            ax.plot(ks[m], [e[k][op] for k in ks[m]], color=c, marker=mk, label=lab,
                    markeredgecolor="white", markeredgewidth=.5)
        pow2_axis(ax, ks[m])
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
        ax.set_ylabel("Verification time (ms)")
        ax.set_xlabel(f"Records per group, k\n({tag}) m = {m}")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=3, frameon=False, fontsize=7.5,
               columnspacing=1.2, handlelength=1.8)
    axes[1].set_ylabel("")
    axes[1].set_xticks(ks[512], [str(k) if i % 2 else "" for i, k in enumerate(ks[512])])
    fig.tight_layout(rect=(0, 0, 1, .92), w_pad=.8)
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"fig_group_size.{ext}")

if 512 in out["best_k"]:
    fig, axes = plt.subplots(1, 2, figsize=(4.6, 2.05), sharey=True)
    for ax, m, tag in zip(axes, (64, 512), "ab"):
        for key, c, ls, lab in [("data", BLUE, "-", "Least data"),
                                ("time_batched", ORANGE, "--", "Least verification time")]:
            xs, ys = [], []
            for k, a0, a1 in out["best_k"][m][key]:
                xs += [a0 + 1, (a1 if a1 is not None else 9999) + 2]
                ys += [k, k]
            ax.plot(xs, ys, color=c, ls=ls, label=lab)
        ax.set_xscale("log")
        ax.set_xlim(1, 10000)
        ax.set_xticks([1, 11, 101, 1001, 10001], ["0", "10", "100", "10³", "10⁴"])
        ax.minorticks_off()
        ax.set_yscale("log", base=2)
        ax.set_yticks([1, 4, 16, 64, 256], ["1", "4", "16", "64", "256"])
        ax.set_xlabel(f"Audits per batch, a\n({tag}) m = {m}")
    axes[0].set_ylabel("Best group size, k")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=2, frameon=False, fontsize=7.5)
    fig.tight_layout(rect=(0, 0, 1, .91), w_pad=.6)
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"fig_best_k.{ext}")

if len(e2):
    fig, ax = plt.subplots(figsize=(3.45, 1.8))
    ms_ = [2**i for i in range(10)]
    for s, c, mk, lab in [("S1", BLUE, "o", "Per-record"), ("S2", ORANGE, "s", "Aggregated"),
                          ("S3", AQUA, "^", "Merkle root"), ("S4", "#f2a600", "D", "Grouped Merkle")]:
        # S2 has one proof, so the ordinary verifier is used.
        op = "verify_whole" if s == "S2" else "verify_whole_batched"
        ax.plot(ms_, [out["e2"][f"{s}/64/{m}/{op}"] / m for m in ms_], color=c, marker=mk,
                label=lab, markeredgecolor="white", markeredgewidth=.5)
    pow2_axis(ax, ms_)
    ax.set_ylim(0)
    ax.set_xlabel("Records per batch, m")
    ax.set_ylabel("Time per record (ms)")
    ax.legend(frameon=False, ncol=2, fontsize=7.5, loc="upper right")
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"fig_scaling.{ext}")

# The figure of the paper: scaling with the batch, and the group size for 512 records.
if len(e2) and 512 in out["e4"]:
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(4.6, 2.15))
    for s, c, mk, lab in [("S1", BLUE, "o", "Per-record"), ("S2", ORANGE, "s", "Aggregated"),
                          ("S3", AQUA, "^", "Merkle root"), ("S4", "#f2a600", "D", "Grouped Merkle")]:
        op = "verify_whole" if s == "S2" else "verify_whole_batched"
        a1.plot(ms_, [out["e2"][f"{s}/64/{m}/{op}"] / m for m in ms_], color=c, marker=mk,
                label=lab, markeredgecolor="white", markeredgewidth=.5)
    e = out["e4"][512]
    for op, c, mk, ls, lab in [("verify_whole", INK, "o", "-", "Batch, one by one"),
                               ("verify_whole_batched", "#8a4fd0", "s", "-", "Batch, batched"),
                               ("verify_audit", "#7a7a7a", "^", "--", "One audit")]:
        a2.plot(ks[512], [e[k][op] for k in ks[512]], color=c, marker=mk, ls=ls, label=lab,
                markeredgecolor="white", markeredgewidth=.5)
    for ax, vals in ((a1, ms_), (a2, ks[512])):
        pow2_axis(ax, vals)
        ax.set_xticks(vals, [str(k) if i % 2 else "" for i, k in enumerate(vals)])
        ax.legend(frameon=False, ncol=2, fontsize=7, loc="lower center", bbox_to_anchor=(.45, 1),
                  columnspacing=1, handlelength=1.8, borderaxespad=.2)
    a1.set_ylim(0)
    a1.set_xlabel("Records per batch, m\n(a) k = min(m, 8) if grouped")
    a1.set_ylabel("Time per record (ms)")
    a2.set_yscale("log")
    a2.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    a2.set_xlabel("Records per group, k\n(b) Grouped Merkle, m = 512")
    a2.set_ylabel("Total time (ms)")
    fig.tight_layout(w_pad=.8)
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"fig_verification.{ext}")

if len(e6):
    fig, ax = plt.subplots(figsize=(3.45, 2.1))
    for op, c, mk, lab in [("separate_one_by_one", BLUE, "o", "Separate, one by one"),
                           ("separate_batched", ORANGE, "s", "Separate, batched"),
                           ("aggregated", AQUA, "^", "One aggregated proof")]:
        x = out["e6"][op]
        ax.plot(list(x), list(x.values()), color=c, marker=mk, label=lab,
                markeredgecolor="white", markeredgewidth=.5)
    pow2_axis(ax, list(x))
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_xlabel("Number of 64-bit values")
    ax.set_ylabel("Verification time (ms)")
    ax.legend(frameon=False, fontsize=7.5)
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"fig_batching.{ext}")

print(json.dumps({k: out[k] for k in ("runs", "size_rows_checked", "prim", "best_k",
                                      "range_share", "spread") if k in out}, indent=1))
