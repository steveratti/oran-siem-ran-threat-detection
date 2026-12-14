#!/usr/bin/env python3
"""Reviewer R1.4: SIEM jamming rules on SIMULATED non-malicious low SINR (no injection).
Rules (as in the paper, per run and 1 s window):  R0 serving L3 SINR < GAMMA;
  R1 serving AND best neighbour < GAMMA (no usable cell);  R2 R1 with >= UMIN distinct UEs in the window.
Thresholds N = 1 + largest k-window minimum over jammer-free tuning runs (seeds 1-5), alarm at k consecutive windows >= N.
Two fittings: 'base' (fitted on the paper deployment, transferred unchanged) and 'own' (refitted per deployment).
Usage: python3 lowsinr_eval.py ~/lowsinr_runs/full full"""
import glob, os, re, sys, warnings; warnings.filterwarnings("ignore")
import numpy as np, pandas as pd
from scipy.stats import beta
GAMMA, UMIN, KS = -12.0, 2, (1, 3, 10)
root, mode = os.path.expanduser(sys.argv[1]), (sys.argv[2] if len(sys.argv) > 2 else "full")
OUTD = os.path.dirname(os.path.abspath(__file__))

def read(f):
    d = pd.read_csv(f, index_col=False, encoding="latin-1", dtype={"timestamp": str})
    d.columns = d.columns.str.strip()
    return d.loc[:, ~d.columns.str.startswith("Unnamed")]

SEEN = {}
def reports(run):
    parts = []
    for f in glob.glob(f"{run}/cu-cp-cell-*.txt"):
        if f.endswith("-cell-1.txt"):                     # LTE anchor, as in the paper
            continue
        d = read(f)
        s = [c for c in d.columns if c.startswith("L3 serving SINR") and "3gpp" not in c]
        nb = [c for c in d.columns if c.startswith("L3 neigh SINR") and "3gpp" not in c]
        if not s:
            continue
        if "cols" not in SEEN:
            SEEN["cols"] = 1; print(f"[columns] serving {s[0]!r}; {len(nb)} neighbour SINR columns {nb[:2]}...")
        uec = "UE (imsi)" if "UE (imsi)" in d.columns else "ueImsiComplete"
        ok = pd.to_numeric(d["timestamp"], errors="coerce").notna()
        ts = d.loc[ok, "timestamp"].str.strip().str.split(".").str[0].astype("int64")
        nbv = d.loc[ok, nb].apply(pd.to_numeric, errors="coerce") if nb else pd.DataFrame(index=d.index[ok])
        parts.append(pd.DataFrame({"ts": ts.values, "ue": pd.to_numeric(d.loc[ok, uec], errors="coerce").values,
                                   "sinr": pd.to_numeric(d.loc[ok, s[0]], errors="coerce").values,
                                   "nbest": nbv.max(axis=1).values if nb else np.nan}))
    if not parts:
        return None
    x = pd.concat(parts)
    x = x[x.ue.notna() & x.sinr.notna()]
    x["t_ms"] = (x.ts - x.ts.min() + 50) // 50 * 50
    return x

def counts(x):
    w = (x.t_ms // 1000).astype(int); W = range(0, int(w.max()) + 1)
    low = x.sinr < GAMMA; alll = low & ~(x.nbest >= GAMMA)
    c0 = low.groupby(w).sum().reindex(W, fill_value=0).values
    c1 = alll.groupby(w).sum().reindex(W, fill_value=0).values
    u1 = x[alll].groupby(w[alll]).ue.nunique().reindex(W, fill_value=0).values
    return c0, c1, u1

def series(c, rule):
    c0, c1, u1 = c
    return c0 if rule == "R0" else c1 if rule == "R1" else np.where(u1 >= UMIN, c1, 0)

def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1); hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return f"{k:2d}/{n} [{100*lo:5.1f},{100*hi:5.1f}]%"

rows, win = [], []
for run in sorted(glob.glob(f"{root}/*/*_r*")):
    m = re.search(r"/(\w+)/(ctrl|jam50)_r(\d+)$", run)
    if not m or not os.path.exists(f"{run}/done"):
        continue
    dep, cond, seed = m.group(1), m.group(2), int(m.group(3))
    x = reports(run)
    if x is None:
        print("  NO CU-CP LOGS in", run); continue
    if "units" not in SEEN:
        SEEN["units"] = 1
        print(f"[units check] serving median {x.sinr.median():.1f} dB, best neighbour median {x.nbest.median():.1f} dB")
    c = counts(x); low = x[x.sinr < GAMMA]
    rows.append(dict(dep=dep, cond=cond, seed=seed, n_ue=int(x.ue.nunique()), n_rep=len(x), n_low=len(low),
                     n_low_goodnb=int((low.nbest >= GAMMA).sum()), max_u1=int(c[2].max()), c=c))
    for w_, (a, b_, u) in enumerate(zip(*c)):
        win.append((dep, cond, seed, w_, int(a), int(b_), int(u)))
    print(f"  {dep:6s} {cond:5s} r{seed:<2d}: {x.ue.nunique()} UEs, {len(x)} reports, {len(low)} low SINR, "
          f"max UEs without usable cell in a window {c[2].max()}", flush=True)
D = pd.DataFrame(rows)
pd.DataFrame(win, columns=["dep", "cond", "seed", "w", "n_low_r0", "n_nocell_r1", "n_ue_nocell"]).to_csv(
    f"{OUTD}/lowsinr_{mode}_windows.csv", index=False)
if mode != "full":
    print("\npilot OK if every run above shows reports; estimate from the wall times in progress.log"); sys.exit(0)

print("\n=== jammer-free controls: how much low SINR the deployment itself produces ===")
C = D[D.cond == "ctrl"].groupby("dep").agg(runs=("seed", "size"), ues=("n_ue", "max"), reports=("n_rep", "sum"),
        low=("n_low", "sum"), low_goodnb=("n_low_goodnb", "sum"), max_ue_nocell=("max_u1", "max"))
C["low_%"] = (100 * C.low / C.reports).round(2); C["low_with_usable_nb_%"] = (100 * C.low_goodnb / C.low.clip(lower=1)).round(1)
print(C.to_string())

res = []
for k in KS:
    rm = lambda s: pd.Series(s).rolling(k).min().dropna().values
    for rule in ("R0", "R1", "R2"):
        fit = {dep: int(max(rm(series(c, rule)).max() for c in D[(D.dep == dep) & (D.cond == "ctrl") & (D.seed <= 5)].c)) + 1
               for dep in D.dep.unique()}
        for dep in ("base", "sparse", "vsparse", "dense"):
            for how in ("base", "own"):
                if dep not in fit or (how == "own" and dep == "base"):
                    continue
                N = fit["base" if how == "base" else dep]
                for cond in ("ctrl", "jam50"):
                    h = D[(D.dep == dep) & (D.cond == cond) & (D.seed >= 6)]
                    det = [np.argmax(rm(series(c, rule)) >= N) + k for c in h.c if (rm(series(c, rule)) >= N).any()]
                    res.append(dict(k=k, rule=rule, dep=dep, fit=how, N=N, cond=cond, alarms=len(det), n=len(h),
                                    ci=cp(len(det), len(h)), median_s=(np.median(det) if det and cond == "jam50" else np.nan)))
R = pd.DataFrame(res)
for k in KS:
    print(f"\n=== k = {k} s: alarms on test runs (seeds 6-15). ctrl = false alarms, jam50 = detections ===")
    t = R[R.k == k].pivot_table(index=["rule", "dep", "fit", "N"], columns="cond", values="ci", aggfunc="first")
    print(t.to_string())
R.to_csv(f"{OUTD}/lowsinr_full_results.csv", index=False)
D.drop(columns="c").to_csv(f"{OUTD}/lowsinr_full_runs.csv", index=False)
print(f"\nwritten lowsinr_full_results.csv, lowsinr_full_runs.csv, lowsinr_full_windows.csv in {OUTD}")
