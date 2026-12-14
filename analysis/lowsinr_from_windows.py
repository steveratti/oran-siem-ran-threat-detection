#!/usr/bin/env python3
"""Rules R0/R1/R2 on the per-window counts of the low-SINR campaign (all four deployments, k = 1, 3, 10 s).
Usage: python3 lowsinr_from_windows.py data/revision/lowsinr/lowsinr_full_windows.csv"""
import sys, numpy as np, pandas as pd
from scipy.stats import beta
W=pd.read_csv(sys.argv[1]); UMIN=2
def cp(k,n):
    lo=0 if k==0 else beta.ppf(.025,k,n-k+1); hi=1 if k==n else beta.ppf(.975,k+1,n-k); return f"{k}/{n}"
runs={}
for (d,c,s),g in W.groupby(["dep","cond","seed"]):
    g=g.sort_values("w"); runs[(d,c,s)]=(g.n_low_r0.values,g.n_nocell_r1.values,g.n_ue_nocell.values)
def ser(x,r):
    a,b,u=x; return a if r=="R0" else b if r=="R1" else np.where(u>=UMIN,b,0)
out=[]
for k in (1,3,10):
  rm=lambda s: pd.Series(s).rolling(k).min().dropna().values
  for r in ("R0","R1","R2"):
    fit={d:int(max(rm(ser(runs[(d,"ctrl",s)],r)).max() for s in range(1,6)))+1 for d in ("base","sparse","vsparse","dense")}
    for d in ("base","sparse","vsparse","dense"):
      for how in ("base","own"):
        if how=="own" and d=="base": continue
        N=fit["base" if how=="base" else d]; row=dict(k=k,rule=r,dep=d,fit=how,N=N)
        for c in ("ctrl","jam50"):
          det=[np.argmax(rm(ser(runs[(d,c,s)],r))>=N)+k for s in range(6,16) if (rm(ser(runs[(d,c,s)],r))>=N).any()]
          row[c]=cp(len(det),10)
          if c=="jam50": row["med_s"]=np.median(det) if det else np.nan
        out.append(row)
R=pd.DataFrame(out); pd.set_option("display.width",200)
for k in (1,3,10): print(f"--- k={k}"); print(R[R.k==k].drop(columns="k").to_string(index=False))
R.to_csv("lowsinr_recomputed.csv",index=False)
