#!/usr/bin/env python3
"""Reviewer R1.4: low serving SINR can come from fading, coverage holes or blockage, not only from a jammer.
Compares, on the jammer dataset (both jammer positions, 40/50/60 dBm, jammer-free controls), three SIEM rules:
  R0 serving-only (paper): count serving-cell L3 SINR reports < GAMMA per 1 s window.
  R1 all-link:            count only reports whose serving SINR < GAMMA AND whose best neighbour SINR < GAMMA
                          (no cell offers a usable link: interference that degrades every link, as a jammer does;
                          a fade or a cell edge leaves a usable neighbour).
  R2 all-link, multi-UE:  R1, and the window must hold all-link reports from >= UMIN distinct UEs.
Thresholds N are fitted per rule on the jammer-free tuning runs (seeds 1-5) exactly as in the paper
(N = 1 + largest k-window minimum); test seeds 6-30.
Non-malicious low-SINR cases injected into the jammer-free TEST runs (from 10 s to 20 s):
  blockS : one UE, serving link attenuated by DROP dB (blockage/shadowing of the serving link)
  blockA : one UE, all links attenuated by DROP dB (UE enters a building)
  outS   : one UE, serving link in outage (serving SINR set to OUT dB, below gamma), neighbours unchanged
  outA   : one UE, all links in outage (deep coverage hole)
  outA2  : two UEs, all links in outage (shared coverage hole: the limit of the multi-UE condition)
Usage: python3 -I jam_multilink_eval.py ~/jammer_runs [<more dirs>]   (writes jam_multilink_runs.csv)"""
import glob, os, re, sys, warnings; warnings.filterwarnings("ignore")
import numpy as np, pandas as pd
from scipy.stats import beta

GAMMA, UMIN, DROP, OUT, T0, T1 = -12.0, 2, 25.0, -22.0, 10_000, 20_000

def read(f):
    d = pd.read_csv(f, index_col=False, encoding="latin-1", dtype={"timestamp": str})
    d.columns = d.columns.str.strip()
    return d.loc[:, ~d.columns.str.startswith("Unnamed")]

SEEN = {}
def reports(run):
    """one row per serving report: ts, ue, serving SINR, best neighbour SINR (NaN if no neighbour reported)"""
    parts = []
    for f in glob.glob(f"{run}/cu-cp-cell-*.txt"):
        if f.endswith("-cell-1.txt"):          # LTE anchor cell, as in the paper
            continue
        d = read(f)
        s = [c for c in d.columns if c.startswith("L3 serving SINR") and "3gpp" not in c]
        nb = [c for c in d.columns if c.startswith("L3 neigh SINR") and "3gpp" not in c]
        if not s:
            continue
        if "cols" not in SEEN:
            SEEN["cols"] = (s[0], nb); print(f"[columns] serving: {s[0]!r}; neighbour SINR columns: {len(nb)} {nb[:3]}...")
        uec = "UE (imsi)" if "UE (imsi)" in d.columns else "ueImsiComplete"
        ok = pd.to_numeric(d["timestamp"], errors="coerce").notna()
        ts = d.loc[ok, "timestamp"].str.strip().str.split(".").str[0].astype("int64")
        nbv = d.loc[ok, nb].apply(pd.to_numeric, errors="coerce") if nb else pd.DataFrame(index=d.index[ok])
        parts.append(pd.DataFrame({"ts": ts.values, "ue": pd.to_numeric(d.loc[ok, uec], errors="coerce").values,
                                   "sinr": pd.to_numeric(d.loc[ok, s[0]], errors="coerce").values,
                                   "nbest": nbv.max(axis=1).values if nb else np.nan}))
    x = pd.concat(parts)
    x = x[x.ue.notna() & x.sinr.notna()]
    x["t_ms"] = (x.ts - x.ts.min() + 50) // 50 * 50
    if "units" not in SEEN:
        SEEN["units"] = 1
        print(f"[units check] serving SINR median {x.sinr.median():.1f}, range {x.sinr.min():.1f}..{x.sinr.max():.1f}; "
              f"best neighbour median {x.nbest.median():.1f}, range {x.nbest.min():.1f}..{x.nbest.max():.1f} (both must be dB)")
    return x

def counts(x):
    """per 1 s window: R0 count, R1 count, distinct UEs with an all-link report"""
    w = (x.t_ms // 1000).astype(int)
    W = range(0, int(w.max()) + 1)
    low = x.sinr < GAMMA
    alll = low & ~(x.nbest >= GAMMA)                 # NaN neighbour (none reported) counts as no usable link
    c0 = low.groupby(w).sum().reindex(W, fill_value=0).values
    c1 = alll.groupby(w).sum().reindex(W, fill_value=0).values
    u1 = x[alll].groupby(w[alll]).ue.nunique().reindex(W, fill_value=0).values
    return c0, c1, u1

def inject(x, ues, mode):
    y = x.copy()
    m = y.ue.isin(ues) & (y.t_ms >= T0) & (y.t_ms < T1)
    if mode.startswith("block"):
        y.loc[m, "sinr"] -= DROP
        if mode == "blockA":
            y.loc[m, "nbest"] -= DROP
    else:
        y.loc[m, "sinr"] = OUT
        if mode in ("outA", "outA2"):
            y.loc[m, "nbest"] = OUT
    return y

def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return f"{k:2d}/{n} [{100*lo:5.1f},{100*hi:5.1f}]%"

rows = []
for root in sys.argv[1:]:
    for run in sorted(glob.glob(os.path.join(os.path.expanduser(root), "*_r*"))):
        m = re.search(r"p(\d+)_on(\d)_r(\d+)$", run)
        if not (os.path.isdir(run) and m):
            continue
        p, on, seed = int(m.group(1)), int(m.group(2)), int(m.group(3))
        scen = "gnb5" if "g5_" in os.path.basename(run) else "gnb3"
        x = reports(run)
        base = dict(scen=scen, power=p if on else 0, seed=seed)
        lowr = x[x.sinr < GAMMA]
        base.update(n_serv=len(x), n_low=len(lowr), n_low_goodnb=int((lowr.nbest >= GAMMA).sum()),
                    n_ue=int(x.ue.nunique()), nb_missing=float(x.nbest.isna().mean()))
        rows.append(dict(base, case="as_run", c=counts(x)))
        if not on and seed >= 6:                                  # non-malicious injections into test controls
            U = sorted(x.ue.unique()); i = seed % len(U)
            for mode in ("blockS", "blockA", "outS", "outA", "outA2"):
                ues = [U[i], U[(i + 1) % len(U)]] if mode == "outA2" else [U[i]]
                rows.append(dict(base, case=mode, c=counts(inject(x, ues, mode))))
        print(f"  read {os.path.basename(run)}: {len(x)} serving reports, {len(lowr)} low", flush=True)
D = pd.DataFrame(rows)

print("\n=== low-SINR serving reports that still had a usable neighbour (>= gamma) ===")
A = D[D.case == "as_run"]
g = A.groupby(["scen", "power"])[["n_low", "n_low_goodnb"]].sum()
g["share_goodnb_%"] = (100 * g.n_low_goodnb / g.n_low.clip(lower=1)).round(1)
print(g.join(A.groupby(["scen", "power"]).nb_missing.mean().round(3)))

def series(c, rule):
    c0, c1, u1 = c
    if rule == "R0": return c0
    if rule == "R1": return c1
    return np.where(u1 >= UMIN, c1, 0)                      # R2

for scen, G in D.groupby("scen"):
    for k in (1, 3):
        rm = lambda s: pd.Series(s).rolling(k).min().dropna().values
        print(f"\n=== [{scen}] k = {k} s ===")
        tune = G[(G.case == "as_run") & (G.power == 0) & (G.seed <= 5)]
        for rule in ("R0", "R1", "R2"):
            N = int(max(rm(series(c, rule)).max() for c in tune.c)) + 1
            out = []
            order = {"as_run": 0, "blockS": 1, "blockA": 2, "outS": 3, "outA": 4, "outA2": 5}
            for (case, pw), h in sorted(G[G.seed >= 6].groupby(["case", "power"]), key=lambda z: (order[z[0][0]], z[0][1])):
                det = [np.argmax(rm(series(c, rule)) >= N) + k if (rm(series(c, rule)) >= N).any() else None for c in h.c]
                t = [d for d in det if d is not None]
                lab = {"as_run": "control" if pw == 0 else f"{pw} dBm", "blockS": "ctrl+1 UE serving -25 dB",
                       "blockA": "ctrl+1 UE all links -25 dB", "outS": "ctrl+1 UE serving outage",
                       "outA": "ctrl+1 UE full outage", "outA2": "ctrl+2 UEs full outage"}[case]
                out.append(f"    {lab:24s} alarms {cp(len(t), len(h))}" + (f"  median {np.median(t):.0f} s" if t and pw else ""))
            print(f"  {rule}: N = {N} (fitted on {len(tune)} jammer-free tuning runs)")
            print("\n".join(out))
D.drop(columns="c").to_csv("jam_multilink_runs.csv", index=False)
print("\nwritten jam_multilink_runs.csv")
