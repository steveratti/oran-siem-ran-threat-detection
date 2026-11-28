#!/usr/bin/env python3
"""Reviewer R2.4: forward raw per-report KPIs vs per-UE 1 s aggregates vs RIC-side alerts only.
(1) HEC payload volume of each option, measured on the Scenario E RAN events;
(2) whether 1 s aggregation at the forwarder changes any RAN alarm (flood rule per UE, jamming rule per run,
    serving cell used for attribution), for k = 3 s and 10 s.
Run in the folder with xcorr_ran.csv:  python3 -I forwarding_options.py"""
import json, warnings; warnings.filterwarnings("ignore")
import numpy as np, pandas as pd
GAMMA = -12.0
R = pd.read_csv("xcorr_ran.csv")
R["w"] = (R.t_ms // 1000).astype(int)
runs = R.run.nunique(); dur = R.groupby("run").t_ms.max() / 1000
ue_s = (R.groupby("run").ue_id.nunique() * dur.round()).sum()          # UE-seconds simulated

def hec(ev, t):
    return json.dumps({"time": t, "index": "oran", "sourcetype": "_json", "event": ev}, separators=(",", ":"))

# (1a) raw events: one per UE and 50 ms report, fields of Algorithm 1 (Scenarios A, D, E)
cols = ["run", "ue_id", "t_ms", "pdcp_thr_kbps", "pdcp_vol", "pdcp_delay_ms", "rlc_buffer", "sinr_db", "cell"]
cols = [c for c in cols if c in R.columns]
smp = R.sample(20000, random_state=0)
raw_b = np.mean([len(hec({c: (None if pd.isna(getattr(r, c)) else getattr(r, c)) for c in cols}, r.t_ms / 1000))
                 for r in smp.itertuples()])
n_raw = len(R)
# (1b) 1 s aggregates per UE
A = R.groupby(["run", "ue_id", "w"]).agg(thr=("pdcp_thr_kbps", "mean"), thr_min=("pdcp_thr_kbps", "min"),
        n=("pdcp_thr_kbps", "size"), n_sinr=("sinr_db", "count"), n_low=("sinr_db", lambda s: int((s < GAMMA).sum())),
        sinr=("sinr_db", "mean"), cell=("cell", lambda c: c.dropna().mode().iloc[0] if c.notna().any() else np.nan)).reset_index()
agg_b = np.mean([len(hec({"run": r.run, "ue_id": int(r.ue_id), "w": int(r.w), "thr_kbps": round(r.thr, 2),
        "n": int(r.n), "n_sinr": int(r.n_sinr), "n_low": int(r.n_low), "sinr_db": None if pd.isna(r.sinr) else round(r.sinr, 2),
        "cell": None if pd.isna(r.cell) else int(r.cell)}, float(r.w))) for r in A.sample(20000, random_state=0).itertuples()])
n_agg = len(A)
alert_b = len(hec({"run": "x_a10_r6", "rule": "flood", "ue_id": 7, "imsi": "001010000000007", "cell": 3,
                   "k_s": 3, "theta_kbps": 4812.2, "value_kbps": 10421.3, "w_alarm": 13}, 13.0))
print(f"Scenario E RAN telemetry: {runs} runs, {ue_s:.0f} UE-seconds")
print(f"raw:   {n_raw:,} events, {raw_b:.0f} B/event as HEC JSON -> {n_raw*raw_b/ue_s:.0f} B per UE-second "
      f"= {n_raw*raw_b/ue_s*86400/1e6:.1f} MB per UE-day")
print(f"1 s:   {n_agg:,} events, {agg_b:.0f} B/event -> {n_agg*agg_b/ue_s:.0f} B per UE-second "
      f"= {n_agg*agg_b/ue_s*86400/1e6:.2f} MB per UE-day  (x{n_raw*raw_b/(n_agg*agg_b):.1f} less)")
print(f"alert: {alert_b} B per alarm event")

# (2) RAN alarms computed from raw reports vs from 1 s aggregates
def rmin(s, K):
    return s.groupby(level=list(range(s.index.nlevels - 1)), group_keys=False).apply(
        lambda g: g.droplevel(list(range(s.index.nlevels - 1))).sort_index().rolling(K).min().dropna()
        .pipe(lambda x: x.set_axis(pd.MultiIndex.from_tuples([g.index[0][:-1] + (w,) for w in x.index], names=s.index.names))))
Fr_raw = R.groupby(["run", "ue_id", "w"]).pdcp_thr_kbps.mean().dropna()
Jr_raw = R.assign(low=(R.sinr_db < GAMMA).astype(int)).groupby(["run", "w"]).low.sum()
C_raw = R.dropna(subset=["cell"]).groupby(["run", "ue_id", "w"]).cell.agg(lambda c: c.mode().iloc[0])
Fr_agg = A.set_index(["run", "ue_id", "w"]).thr.dropna()
Jr_agg = A.groupby(["run", "w"]).n_low.sum()
C_agg = A.dropna(subset=["cell"]).set_index(["run", "ue_id", "w"]).cell
print("per-UE 1 s throughput identical:", np.allclose(Fr_raw.sort_index().values, Fr_agg.sort_index().values))
print("per-run low-SINR counts identical:", Jr_raw.sort_index().equals(Jr_agg.sort_index().astype(Jr_raw.dtype)))
print("serving cell per UE-second identical:", (C_raw.sort_index() == C_agg.sort_index()).all())
