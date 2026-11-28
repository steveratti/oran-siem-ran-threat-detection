"""Figures of the revision: Fig. live_campaign (live RIC-to-SIEM runs) and Fig. jammer_multilink (R0/R1/R2 rules).
usage:
  # 1) rebuild the forwarded events of the 8 live runs from the KPIMON logs (same code as during the runs):
  mkdir -p live_events && cd live_events
  for f in ../data/live/*_kpimon.csv.gz; do n=$(basename $f _kpimon.csv.gz); zcat $f > $n.csv; touch $n.done
    python3 -I ../xapp/agent_forwarder_live.py $n.csv --run $n --cond ${n%%_*} --seed ${n##*_r} --done-file $n.done \
       --dry-run $n.jsonl --local-rules --flood-from 10 --k 3 --nal 11; done; cd ..
  # 2) figures (the multilink numbers are those of data/revision/jam_multilink_output.txt)
  python3 analysis/make_revision_figures.py live_events figures
"""
import json, collections, glob, os, numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
plt.rcParams.update({"font.size": 8, "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#666666",
    "axes.labelcolor": "#191919", "xtick.color": "#666666", "ytick.color": "#666666", "axes.grid": True, "grid.color": "#e6e6e6",
    "grid.linewidth": 0.6, "legend.frameon": False, "pdf.fonttype": 42})
B, O, A, GR = "#257de0", "#f47230", "#00b894", "#9c9c9c"
import sys
OUT = sys.argv[2] if len(sys.argv) > 2 else "figures"
os.makedirs(OUT, exist_ok=True)
# ---------------- Fig. live campaign ----------------
L = sys.argv[1] if len(sys.argv) > 1 else "live_events"
def ev(run):
    for l in open(f"{L}/{run}.jsonl"):
        yield json.loads(l)
fig, ax = plt.subplots(1, 3, figsize=(7.16, 2.3), gridspec_kw=dict(width_ratios=[1.25, 1, 1]))
# (a) seed 6 per-UE throughput
thr = collections.defaultdict(lambda: collections.defaultdict(list)); alarms = {}
for e in ev("a10j50_r6"):
    x = e["event"]
    if e["source"] == "ric_local_alert":
        if x["rule"] == "flood": alarms[x["ue_id"]] = x["w_alarm"]
        continue
    if "pdcp_thr_kbps" in x and "ue_id" in x:
        thr[x["ue_id"]][int(x["t_ms"] // 1000)].append(x["pdcp_thr_kbps"])
for ue in sorted(thr):
    w = sorted(thr[ue]); y = [np.mean(thr[ue][i]) / 1000 for i in w]
    fl = ue in alarms
    ax[0].plot([i + 0.5 for i in w], y, color=O if fl else GR, lw=2 if fl else 1, zorder=3 if fl else 2)
    if fl:
        wa = alarms[ue]; ax[0].plot(wa + 1, np.mean(thr[ue][wa]) / 1000, marker="v", ms=8, color=O, mec="white", mew=1.5, zorder=4)
        ax[0].annotate(f"UE {ue}", (w[-1] + 0.5, y[-1]), xytext=(3, 0), textcoords="offset points", va="center", fontsize=7, color="#191919")
ax[0].axhline(4.81216, color="#191919", ls="--", lw=1); ax[0].text(0.3, 5.05, r"$\theta$ = 4.81 Mb/s", fontsize=7, color="#191919")
ax[0].axvline(10, color="#666666", ls=":", lw=1); ax[0].text(10.4, 6.3, "flood\non", fontsize=7, color="#666666")
ax[0].set_xlabel("simulation time [s]"); ax[0].set_ylabel("1 s mean PDCP throughput [Mb/s]"); ax[0].set_xlim(0, 32.5); ax[0].set_ylim(0, 13.5)
ax[0].set_title("(a) seed 6, per-UE throughput; ▼ alarm", fontsize=8, loc="left")
# (b) low-SINR serving reports per window
for run, col in [(r, O) for r in ["a10j50_r6", "a10j50_r7", "a10j50_r8", "a10j50_r9", "a10j50_r10"]] + [(r, B) for r in ["ctrl_r6", "ctrl_r7", "ctrl_r8"]]:
    c = collections.Counter()
    for e in ev(run):
        x = e["event"]
        if x.get("metric_type") == "serving" and x["sinr_db"] < -12: c[int(x["t_ms"] // 1000)] += 1
    w = list(range(0, 30)); ax[1].step([i + 1 for i in w], [c.get(i, 0) for i in w], where="post", color=col, lw=1.2, alpha=0.9)
ax[1].axhline(11, color="#191919", ls="--", lw=1); ax[1].text(0.5, 13, r"$N_{al}$ = 11", fontsize=7, bbox=dict(fc="white", ec="none", pad=0.5))
ax[1].plot([], [], color=O, label="jammer + flood (5 runs)"); ax[1].plot([], [], color=B, label="control (3 runs)")
ax[1].legend(loc="upper right", fontsize=7, bbox_to_anchor=(1.0, 1.0)); ax[1].set_xlabel("simulation time [s]")
ax[1].set_ylabel("serving reports < −12 dB per 1 s"); ax[1].set_title("(b) jamming rule, live", fontsize=8, loc="left"); ax[1].set_xlim(0, 30)
# (c) E2 header -> xApp arrival CDF
d = []
for f in glob.glob(f"{L}/*.csv"):
    last = None
    for line in open(f):
        p = line.split(",", 3)
        if not p[0].isdigit(): continue
        k = (p[1], p[2])
        if k == last: continue
        last = k; d.append((int(p[0]) - int(p[1])) / 1000)
d = np.sort(d); ax[2].plot(d, np.arange(1, len(d) + 1) / len(d), color=B, lw=2)
md, p95 = np.median(d), np.percentile(d, 95)
ax[2].axvline(md, color="#666666", ls=":", lw=1); ax[2].text(md + 3, 0.12, f"median {md:.0f} ms", fontsize=7, color="#191919")
ax[2].text(p95 - 4, 0.9, f"p95 {p95:.0f} ms", fontsize=7, ha="right", color="#191919")
neg = (d < 0).mean() * 100; ax[2].set_xlim(-10, 265)
ax[2].text(262, 0.45, f"{neg:.1f}% below 0 ms\n(header time later\nthan arrival)", fontsize=6.5, ha="right", color="#666666")
ax[2].set_xlabel("KPM header time → xApp arrival [ms]"); ax[2].set_ylabel("fraction of indications"); ax[2].set_ylim(0, 1.02)
ax[2].set_title(f"(c) E2 delivery, {len(d):,} indications", fontsize=8, loc="left")
fig.tight_layout(w_pad=1.0); fig.savefig(f"{OUT}/live_campaign.pdf"); fig.savefig(f"{OUT}/live_campaign.png", dpi=200)
print("neg%",(d<0).mean()*100, "p5",np.percentile(d,5)); print("E2 indications", len(d), "median", md, "p95", p95, "max", d.max(), "min", d.min())
# ---------------- Fig. multi-link jamming ----------------
fig, ax = plt.subplots(1, 3, figsize=(7.16, 2.25), gridspec_kw=dict(width_ratios=[0.8, 1.35, 0.85]))
P = [0, 40, 50, 60]
ax[0].plot(P, [0, 13.6, 31.8, 50.3], color=B, marker="o", ms=5, lw=2, label="near gNB 3 (10 UEs)")
ax[0].plot(P, [0, 9.9, 22.8, 47.3], color=O, marker="s", ms=5, lw=2, label="2nd position (15 UEs)")
ax[0].set_xticks(P, ["none", "40", "50", "60"]); ax[0].set_xlabel("jammer EIRP [dBm]"); ax[0].set_ylabel("low-SINR reports with\nno usable neighbour [%]")
ax[0].legend(fontsize=6.5, loc="upper left"); ax[0].set_title("(a) all links degraded", fontsize=8, loc="left"); ax[0].set_ylim(0, 78)
cases = ["serving\n−25 dB", "all links\n−25 dB", "serving\noutage", "full\noutage", "2 UEs full\noutage"]
fa = {"R0": [5, 5, 10, 10, 50], "R1": [0, 29, 0, 50, 50], "R2": [0, 0, 0, 0, 50]}
det = {"R0": [48, 50, 50], "R1": [50, 50, 50], "R2": [31, 50, 50]}
cols = {"R0": B, "R1": O, "R2": A}; hat = {"R0": "", "R1": "////", "R2": "...."}
lab = {"R0": "R0 serving only", "R1": "R1 no usable link", "R2": "R2 no usable link, ≥2 UEs"}
wd = 0.26
for j, r in enumerate(["R0", "R1", "R2"]):
    xs = np.arange(5) + (j - 1) * wd
    bars = ax[1].bar(xs, fa[r], wd - 0.03, color=cols[r], hatch=hat[r], edgecolor="white", lw=0.5, label=lab[r])
    for x_, v in zip(xs, fa[r]): ax[1].text(x_, v + 1, str(v), ha="center", fontsize=6, color="#191919")
    xs2 = np.arange(3) + (j - 1) * wd
    ax[2].bar(xs2, det[r], wd - 0.03, color=cols[r], hatch=hat[r], edgecolor="white", lw=0.5)
    for x_, v in zip(xs2, det[r]): ax[2].text(x_, v + 1, str(v), ha="center", fontsize=6, color="#191919")
ax[1].set_xticks(range(5), cases, fontsize=6.5); ax[1].set_ylabel("false alarms (of 50 control runs)"); ax[1].set_ylim(0, 58)
ax[1].set_title("(b) non-malicious low SINR, one UE unless noted", fontsize=8, loc="left"); ax[1].legend(fontsize=6.5, loc="upper left")
ax[2].set_xticks(range(3), ["40", "50", "60"]); ax[2].set_xlabel("jammer EIRP [dBm]"); ax[2].set_ylabel("jammer runs detected (of 50)"); ax[2].set_ylim(0, 58)
ax[2].set_title("(c) jammer detection", fontsize=8, loc="left")
fig.tight_layout(w_pad=0.8); fig.savefig(f"{OUT}/jammer_multilink.pdf"); fig.savefig(f"{OUT}/jammer_multilink.png", dpi=200)
