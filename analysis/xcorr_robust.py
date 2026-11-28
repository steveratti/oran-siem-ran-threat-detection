#!/usr/bin/env python3
"""Scenario E robustness of RAN-IT correlation (reviewer R1.2, R2.5).

Same rules, thresholds and test seeds as analysis/xcorr_eval.py. Varies:
  (1) the IMSI-IP binding seen by the SIEM: complete / missing / stale (swapped) for a fraction of UEs;
  (2) the attack traffic: one external source (as simulated) / flood split over N sources /
      flood sent from the allow-listed server address (compromised or spoofed trusted source);
  (3) the attribution policy:
      P0 (paper): name the largest source in the alarm windows; suppress the alarm if it is allow-listed.
      P1 (fail-open): suppress only if (a) the binding exists, (b) it is consistent: IT bytes towards the
          bound address over the alarm windows match the RAN PDCP volume of the UE within a factor 2,
          (c) allow-listed sources carry >= 90% of those bytes, and (d) no allow-listed source exceeds
          its own envelope (largest per-UE rate of that source over all benign UE traces of seeds 1-5, x1.2);
          otherwise keep the alarm and name every non-allow-listed source with >= 1% of the bytes.
Run in the folder with xcorr_*.csv:  python3 -I xcorr_robust.py
"""
import sys, warnings; warnings.filterwarnings("ignore")
import numpy as np, pandas as pd

START, WARM, GAMMA, P_SCAN, EXT, TRUST = 10, 10, -12.0, 15, "2.0.0.2", "1.0.0.2"
R = pd.read_csv("xcorr_ran.csv", usecols=["run", "cond", "seed", "t_ms", "ue_id", "pdcp_thr_kbps", "sinr_db", "cell"])
I0 = pd.read_csv("xcorr_it.csv")
B0 = pd.read_csv("xcorr_ueip.csv")
T = pd.read_csv("xcorr_truth.csv")
CLS = pd.read_csv("xcorr_assets.csv").set_index("ue_id").dev_class
KNOWN = set(pd.read_csv("known_services.csv").query("trusted == 1").ip)
R["w"] = (R.t_ms // 1000).astype(int); I0["w"] = I0.t_s.astype(int)
meta = R.groupby("run")[["cond", "seed"]].first()
meta["dep"] = meta.cond.map(lambda c: "iot" if c.startswith("iot") else "ue")
tune_ctrl = meta[meta.cond.isin(["ctrl", "iotc"]) & (meta.seed <= 5)].index
tune_nojam = meta[meta.cond.isin(["ctrl", "a10", "scan", "iotc", "iotbv"]) & (meta.seed <= 5)].index
tune_all = meta[meta.seed <= 5].index
test = meta[meta.seed >= 6].copy()
TRUE_IP = {(r.run, r.imsi): r.ue_ip for r in B0.itertuples()}
role = {(r.run, r.imsi): r.role for r in T.itertuples()}
truth = {"ctrl": set(), "a10": {"flood"}, "j50": {"jam"}, "a10j50": {"jam", "flood"}, "iotc": set(),
         "iotbv": {"flood", "bot"}, "scan": {"scan"}}

def rmin(s, K, fill=None):
    lv = list(range(s.index.nlevels - 1)); out = []
    for key, g in s.groupby(level=lv):
        g = g.droplevel(lv).sort_index()
        if fill is not None:
            g = g.reindex(range(g.index.min(), max(g.index.max(), 0) + 1), fill_value=fill)
        r = g.rolling(K).min().dropna()
        key = key if isinstance(key, tuple) else (key,)
        r.index = pd.MultiIndex.from_tuples([key + (w,) for w in r.index], names=s.index.names)
        out.append(r)
    return pd.concat(out)

# ---- RAN side (independent of the binding and of the IT traffic) ----
Fr = R.groupby(["run", "ue_id", "w"]).pdcp_thr_kbps.mean().dropna()
Jr = R.assign(low=(R.sinr_db < GAMMA).astype(int)).groupby(["run", "w"]).low.sum()
CELL = R.dropna(subset=["cell"]).groupby(["run", "ue_id", "w"]).cell.agg(lambda c: c.mode().iloc[0])
RAN = {}
for K in (3, 10):
    mF = rmin(Fr, K); mJ = rmin(Jr, K)
    x = mF[mF.index.get_level_values("run").isin(tune_ctrl) & (mF.index.get_level_values("w") >= WARM)]
    c = np.array([CLS.get(k[1], "mobile") for k in x.index])
    thF = {k: (float(x[c == k].max()) if (c == k).any() else 0.0) + 1e-6 for k in ("mobile", "iot")}
    xJ = mJ[mJ.index.get_level_values("run").isin(tune_nojam)]
    NJ = {d: int(xJ[[meta.dep[r] == d for r in xJ.index.get_level_values("run")]].max()) + 1 for d in ("ue", "iot")}
    sel = lambda m: m[m.index.get_level_values("run").isin(test.index) & (m.index.get_level_values("w") >= WARM)]
    a = sel(mF).reset_index(name="v"); a["cls"] = a.ue_id.map(lambda u: CLS.get(u, "mobile"))
    ranF = a[a.v > a.cls.map(thF)].groupby(["run", "ue_id"]).w.min().reset_index()
    ranF["role"] = [role.get((r, u), "none") for r, u in zip(ranF.run, ranF.ue_id)]
    a = sel(mJ).reset_index(name="v"); a["dep"] = a.run.map(meta.dep)
    ranJ = a[a.v >= a.dep.map(NJ)].groupby("run").w.min()
    RAN[K] = (ranF, ranJ)

def transform(I, mode, n_src=1):
    """attack-traffic variants applied to the flow records (the RAN events are unchanged)"""
    I = I.copy()
    if mode == "split":          # flood from n_src external sources, bytes split evenly per record
        m = (I.src_ip == EXT) & (I.direction == "dl")
        parts = []
        for j in range(n_src):
            p = I[m].copy(); p["src_ip"] = f"2.0.0.{2 + j}"
            p["bytes"] = p.bytes / n_src; p["packets"] = p.packets / n_src; parts.append(p)
        I = pd.concat([I[~m]] + parts, ignore_index=True)
    elif mode == "trusted":      # flood sent from (or spoofing) the allow-listed server address
        m = (I.src_ip == EXT) & (I.direction == "dl")
        I.loc[m, "src_ip"] = TRUST
    return I

def binding(mode, frac, rng):
    """IMSI-IP table seen by the SIEM"""
    B = B0.copy()
    if mode == "complete" or frac == 0:
        return B
    out = []
    for run, g in B.groupby("run"):
        g = g.copy(); n = int(round(frac * len(g)))
        idx = rng.choice(g.index, size=n, replace=False)
        if mode == "missing":
            g = g.drop(idx)
        elif mode == "stale":   # the selected UEs' addresses are permuted among them (outdated after re-attach)
            if n >= 2:
                ips = g.loc[idx, "ue_ip"].values
                g.loc[idx, "ue_ip"] = np.roll(ips, 1)
        out.append(g)
    return pd.concat(out)

_CACHE = {}
def evaluate(K, I, B, policy, key=None):
    ranF, ranJ = RAN[K]
    ranF = ranF.copy()
    ip2imsi = {(r.run, r.ue_ip): r.imsi for r in B.itertuples()}
    imsi2ip = {(r.run, r.imsi): r.ue_ip for r in B.itertuples()}
    cls_ip = lambda run, ip: CLS.get(ip2imsi.get((run, ip), -1), "unknown")
    DL = I[I.direction == "dl"].groupby(["run", "dst_ip", "src_ip", "w"]).bytes.sum() * 8 / 1000
    UL = I[I.direction == "ul"].groupby(["run", "src_ip", "w"]).bytes.sum() * 8 / 1000
    PT = I[(I.direction == "ul") & (I.proto == 17)].groupby(["run", "src_ip", "dst_ip", "w"]).dst_port.nunique()
    ck = (K, key)
    if key is None or ck not in _CACHE:
        _CACHE[ck] = (rmin(DL, K, fill=0.0), rmin(UL, K, fill=0.0), rmin(PT, K, fill=0))
    mD, mU, mP = _CACHE[ck]
    # thresholds are fitted with the true binding on the tuning runs (the perturbation affects the test period)
    tip = {(r.run, r.ue_ip): r.imsi for r in B0.itertuples()}
    tcls = lambda run, ip: CLS.get(tip.get((run, ip), -1), "mobile")
    def fit(m):
        x = m[m.index.get_level_values("run").isin(tune_ctrl) & (m.index.get_level_values("w") >= WARM)]
        c = np.array([tcls(k[0], k[1]) for k in x.index])
        return {k: (float(x[c == k].max()) if (c == k).any() else 0.0) + 1e-6 for k in ("mobile", "iot")}
    thD, thU = fit(mD), fit(mU)
    thD["unknown"] = thD["mobile"]; thU["unknown"] = thU["mobile"]     # no binding: fall back to the mobile class
    # envelope of each allow-listed source: largest per-UE rate over all benign UE traces of seeds 1-5 (x1.2)
    x = mD[mD.index.get_level_values("run").isin(tune_all) & (mD.index.get_level_values("w") >= WARM)].reset_index(name="v")
    x = x[x.src_ip.isin(KNOWN)]
    x["role"] = [role.get((r, tip.get((r, ip))), "none") for r, ip in zip(x.run, x.dst_ip)]
    x["cls"] = [tcls(r, ip) for r, ip in zip(x.run, x.dst_ip)]
    env = (x[x.role == "none"].groupby(["src_ip", "cls"]).v.max() * 1.2).to_dict()
    sel = lambda m: m[m.index.get_level_values("run").isin(test.index) & (m.index.get_level_values("w") >= WARM)]
    a = sel(mD).reset_index(name="v"); a["cls"] = [cls_ip(r, ip) for r, ip in zip(a.run, a.dst_ip)]
    itD = a[a.v > a.cls.map(thD)].groupby(["run", "dst_ip", "src_ip"]).w.min().reset_index()
    a = sel(mU).reset_index(name="v"); a["cls"] = [cls_ip(r, ip) for r, ip in zip(a.run, a.src_ip)]
    itU = a[a.v > a.cls.map(thU)].groupby(["run", "src_ip"]).w.min().reset_index()
    a = sel(mP).reset_index(name="v")
    itS = a[a.v >= P_SCAN].groupby(["run", "src_ip"]).w.min().reset_index()
    IBY = {r: g for r, g in I.groupby("run")}
    thrW = Fr  # RAN PDCP per UE and window (kb/s)
    # ---- attribution of each RAN flood alarm ----
    res = []
    for r_, u, w in zip(ranF.run, ranF.ue_id, ranF.w):
        ip = imsi2ip.get((r_, u))
        if ip is None:
            res.append(dict(named=set(), suppressed=False, status="unbound")); continue
        Ir = IBY[r_]
        x = Ir[(Ir.dst_ip == ip) & (Ir.direction == "dl") & (Ir.w > w - K) & (Ir.w <= w)].groupby("src_ip").bytes.sum()
        if policy == "P0":
            if len(x) == 0:
                res.append(dict(named=set(), suppressed=False, status="no flows")); continue
            top = x.idxmax()
            res.append(dict(named={top}, suppressed=top in KNOWN, status="ok")); continue
        # P1
        it_kbps = x.sum() * 8 / 1000 / K
        ran_kbps = thrW.loc[r_, u].loc[w - K + 1: w].mean() if (r_, u) in thrW.index else np.nan
        consistent = len(x) > 0 and ran_kbps > 0 and 0.5 <= it_kbps / ran_kbps <= 2.0
        share_t = x[x.index.isin(KNOWN)].sum() / x.sum() if len(x) else 0.0
        c = CLS.get(u, "mobile")
        over_env = any((x[s] * 8 / 1000 / K) > env.get((s, c), 0.0) for s in x.index if s in KNOWN)
        named = {s for s in x.index if s not in KNOWN and x[s] / x.sum() >= 0.01}
        if over_env:
            named |= {f"{s} (above envelope)" for s in x.index if s in KNOWN and (x[s] * 8 / 1000 / K) > env.get((s, c), 0.0)}
        sup = bool(consistent and share_t >= 0.9 and not over_env)
        res.append(dict(named=named, suppressed=sup, status="ok" if consistent else "inconsistent binding"))
    ranF["named"] = [d["named"] for d in res]; ranF["suppressed"] = [d["suppressed"] for d in res]
    ranF["status"] = [d["status"] for d in res]
    # IT alarms: suppress allow-listed sources only within their envelope under P1; resolve IMSI, class, cell
    itD["imsi"] = [ip2imsi.get((r, ip)) for r, ip in zip(itD.run, itD.dst_ip)]
    itD["true_imsi"] = [tip.get((r, ip)) for r, ip in zip(itD.run, itD.dst_ip)]
    if policy == "P0":
        itD["suppressed"] = itD.src_ip.isin(KNOWN)
    else:
        def over(r_, ip, s, w):
            if s not in KNOWN: return True
            v = mD.get((r_, ip, s, w), 0.0); c = CLS.get(tip.get((r_, ip)), "mobile")
            return v > env.get((s, c), 0.0)
        itD["suppressed"] = [not over(r_, ip, s, w) for r_, ip, s, w in zip(itD.run, itD.dst_ip, itD.src_ip, itD.w)]
    for d in (itU, itS):
        d["imsi"] = [ip2imsi.get((r, ip)) for r, ip in zip(d.run, d.src_ip)]
        d["true_imsi"] = [tip.get((r, ip)) for r, ip in zip(d.run, d.src_ip)]
        d["role"] = [role.get((r, u), "none") for r, u in zip(d.run, d.true_imsi)]
        d["cls"] = d.imsi.map(lambda u: CLS.get(u, "unknown") if u == u and u is not None else "unknown")
        def cell(r_, u, w):
            if u is None or u != u or (r_, u) not in CELL.index: return None
            c = CELL.loc[r_, u]; c = c[(c.index > w - K) & (c.index <= w)]
            return int(c.mode().iloc[0]) if len(c) else None
        d["cell"] = [cell(r_, u, w) for r_, u, w in zip(d.run, d.imsi, d.w)]
        d["true_cell"] = [cell(r_, u, w) for r_, u, w in zip(d.run, d.true_imsi, d.w)]
    # ---- metrics ----
    tt = T[T.run.isin(test.index)]
    ft = ranF[(ranF.role == "flood_target") & (ranF.w >= START)]
    attackers = lambda s: {n for n in s if n.startswith("2.0.0.") or "above envelope" in n}
    m = {}
    m["flood alarms"] = len(ft)
    m["flood alarms kept"] = int((~ft.suppressed).sum())
    m["flood: attacker named"] = int(sum(bool(attackers(s)) for s in ft.named))
    m["RAN false alarms"] = int((ranF.role == "none").sum())
    m["RAN false alarms suppressed"] = int(ranF[ranF.role == "none"].suppressed.sum())
    m["unbound/inconsistent alarms"] = int(ranF.status.isin(["unbound", "inconsistent binding"]).sum())
    fl = itD[itD.true_imsi.map(lambda u: u is not None)]
    fl_t = fl[[role.get((r, u)) == "flood_target" for r, u in zip(fl.run, fl.true_imsi)]]
    m["IT DL: flood targets alarmed (unsuppressed)"] = fl_t[~fl_t.suppressed].groupby(["run", "true_imsi"]).ngroups
    bots = itU[itU.role == "bot"]; sc = itS[itS.role == "scanner"]
    m["bots: IMSI correct"] = int((bots.imsi == bots.true_imsi).sum()); m["bots"] = len(bots)
    m["bots: cell correct"] = int(((bots.cell == bots.true_cell) & (bots.imsi == bots.true_imsi)).sum())
    m["scanners: IMSI correct"] = int((sc.imsi == sc.true_imsi).sum()); m["scanners"] = len(sc)
    # run-level labels (correlated detector)
    ok = 0
    for r_, x in test.iterrows():
        fr = ranF[ranF.run == r_]
        dI = itD[(itD.run == r_) & ~itD.suppressed]
        lab = ({"flood"} if (len(fr[~fr.suppressed]) or len(dI)) else set()) | ({"jam"} if r_ in ranJ.index else set())
        lab |= {"bot"} if ((itU.run == r_) & (itU.cls == "iot")).any() else set()
        lab |= {"scan"} if (itS.run == r_).any() else set()
        ok += lab == truth[x.cond]
    m["run labels correct (of 70)"] = ok
    return m

if __name__ == "__main__":
    rows = []
    reps = 20
    for K in (3, 10):
        for pol in ("P0", "P1"):
            for traffic, n in (("as simulated", 1), ("split", 4), ("split", 10), ("trusted", 1)):
                I = transform(I0, "split" if traffic == "split" else traffic, n)
                tname = traffic if traffic != "split" else f"split over {n} sources"
                for bmode, frac in (("complete", 0.0), ("missing", 0.1), ("missing", 0.5), ("stale", 0.1), ("stale", 0.5)):
                    if traffic != "as simulated" and bmode != "complete":
                        continue
                    R_ = reps if bmode != "complete" else 1
                    acc = []
                    for rep in range(R_):
                        rng = np.random.default_rng(1000 + rep)
                        acc.append(evaluate(K, I, binding(bmode, frac, rng), pol, key=tname))
                    mm = pd.DataFrame(acc).mean().round(1).to_dict()
                    rows.append(dict(k=K, policy=pol, traffic=tname, binding=f"{bmode} {int(frac*100)}%" if frac else bmode, **mm))
                    print(rows[-1], flush=True)
    pd.DataFrame(rows).to_csv("xcorr_robust_results.csv", index=False)
