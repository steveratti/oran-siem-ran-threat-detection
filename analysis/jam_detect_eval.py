#!/usr/bin/env python3
"""Scenario B jamming rule on the public jammer dataset (v2.0), both jammer positions.
Rule (paper, Sec. V-B1): per run, count serving-cell L3 SINR reports < gamma in each 1 s window of simulation
time (CU-CP reports of gNB cells 2-5); alarm when a window holds >= N_al reports for k consecutive windows.
N_al = 1 + largest k-window minimum over the jammer-free tuning runs (seeds 1-5). Test seeds 6-30.
Usage: python3 -I jam_detect_eval.py <dir with extracted run folders> [<another dir> ...]"""
import glob, os, re, sys, warnings; warnings.filterwarnings("ignore")
import numpy as np, pandas as pd
from scipy.stats import beta
GAMMA = -12.0

def read(f):
    d = pd.read_csv(f, index_col=False, encoding="latin-1", dtype={"timestamp": str})
    d.columns = d.columns.str.strip()
    return d.loc[:, ~d.columns.str.startswith("Unnamed")]

def serving(run):
    parts = []
    for f in glob.glob(f"{run}/cu-cp-cell-*.txt"):
        if f.endswith("-cell-1.txt"):
            continue
        d = read(f)
        col = [c for c in d.columns if c.startswith("L3 serving SINR") and "3gpp" not in c]
        if not col:
            continue
        uec = "UE (imsi)" if "UE (imsi)" in d.columns else "ueImsiComplete"
        ok = pd.to_numeric(d["timestamp"], errors="coerce").notna()
        ts = d.loc[ok, "timestamp"].str.strip().str.split(".").str[0].astype("int64")
        parts.append(pd.DataFrame({"ts": ts.values, "ue": pd.to_numeric(d.loc[ok, uec], errors="coerce").values,
                                   "sinr": pd.to_numeric(d.loc[ok, col[0]], errors="coerce").values}))
    x = pd.concat(parts).dropna()
    x["t_ms"] = (x.ts - x.ts.min() + 50) // 50 * 50
    return x

def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return f"{k}/{n} [{100*lo:.1f}, {100*hi:.1f}]%"

rows = []
for root in sys.argv[1:]:
    for run in sorted(glob.glob(os.path.join(root, "*_r*"))):
        if not os.path.isdir(run):
            continue
        m = re.search(r"p(\d+)_on(\d)_r(\d+)$", run)
        if not m:
            continue
        p, on, seed = int(m.group(1)), int(m.group(2)), int(m.group(3))
        x = serving(run)
        w = (x.t_ms // 1000).astype(int)
        cnt = (x.sinr < GAMMA).groupby(w).sum().reindex(range(0, int(w.max()) + 1), fill_value=0)
        rows.append(dict(scen="gnb5" if "g5_" in os.path.basename(run) else "gnb3", power=p if on else 0, seed=seed,
                         n_serv=len(x), n_low=int((x.sinr < GAMMA).sum()), counts=cnt.values))
D = pd.DataFrame(rows)
print(D.groupby(["scen", "power"]).agg(runs=("seed", "size"), serv_med=("n_serv", "median"),
      low_med=("n_low", "median"), low_min=("n_low", "min"), low_max=("n_low", "max")))
for scen, g in D.groupby("scen"):
    for k in (1, 3, 10):
        rm = lambda c: pd.Series(c).rolling(k).min().dropna().values
        tune = g[(g.power == 0) & (g.seed <= 5)]
        N = int(max(rm(c).max() for c in tune.counts)) + 1
        print(f"\n[{scen}] k = {k} s: N_al = {N} (fitted on {len(tune)} jammer-free tuning runs)")
        for pw, h in g[g.seed >= 6].groupby("power"):
            det = [np.argmax(rm(c) >= N) + k if (rm(c) >= N).any() else None for c in h.counts]
            k_det = sum(d is not None for d in det)
            t = [d for d in det if d is not None]
            lab = "control (false alarm)" if pw == 0 else f"{pw} dBm"
            print(f"  {lab:22s} alarms {cp(k_det, len(h))}" + (f"  time-to-detect median {np.median(t):.0f} s, max {max(t)} s" if t and pw else ""))
D.drop(columns="counts").to_csv("jam_detect_runs.csv", index=False)
