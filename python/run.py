"""Runs the Rust benchmark on one performance core and stores the CSV files.

Usage: python python/run.py [--reps 100] [--runs 3] [--only e1 e4]
"""
import argparse
import ctypes
import json
import os
import pathlib
import platform
import subprocess
import time

import psutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXE = pathlib.Path(os.environ.get("BENCH_EXE", ROOT / "target/release/grouped-merkle-bench.exe"))
CORE = 4  # a performance core of the i9-12900 (logical CPUs 0 to 15)

ap = argparse.ArgumentParser()
ap.add_argument("--reps", type=int, default=100)
ap.add_argument("--runs", type=int, default=3)
ap.add_argument("--only", nargs="*", default=["prim", "e1", "e4", "e6", "e2", "e7"])
ap.add_argument("--out", type=pathlib.Path, default=ROOT / "results")
a = ap.parse_args()
a.out.mkdir(parents=True, exist_ok=True)

plug = psutil.sensors_battery()
info = {
    "cpu": platform.processor(), "os": platform.platform(), "core": CORE,
    "ram_gb": round(psutil.virtual_memory().total / 2**30, 1),
    "on_mains_power": None if plug is None else plug.power_plugged,
    "rustc": subprocess.check_output(["rustc", "--version"], text=True, cwd=ROOT).strip(),
    "reps": a.reps, "runs": a.runs, "started": time.strftime("%Y-%m-%d %H:%M:%S"),
}
(a.out / "machine.json").write_text(json.dumps(info, indent=2))

# Keep Windows awake while this script runs (released when it ends).
ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)

for run in range(1, a.runs + 1):
    for exp in a.only:
        reps = a.reps * 10 if exp == "prim" else a.reps // 5 if exp in ("e7", "e11") else a.reps
        t = time.time()
        tmp = a.out / f"{exp}_run{run}.part"
        with open(tmp, "w") as f, open(a.out / "progress.txt", "w") as log:
            p = subprocess.Popen([str(EXE), exp, str(reps), str(1000 + run)],
                                 stdout=f, stderr=log)
            q = psutil.Process(p.pid)
            # e7 uses all eight performance cores, one logical CPU of each.
            q.cpu_affinity(list(range(0, 16, 2)) if exp == "e7" else [CORE])
            q.nice(psutil.HIGH_PRIORITY_CLASS)
            if p.wait() != 0:
                raise SystemExit(f"{exp} run {run} failed")
        tmp.replace(tmp.with_suffix(".csv"))
        print(f"{exp} run {run}: {time.time() - t:.0f} s", flush=True)
