#!/usr/bin/env python3
"""Agent/Forwarder (Algorithm 1), streaming version for the live RIC -> SIEM test.

Follows the CSV log of xapp_siem_kpimon while it is written, and for every new line:
  select    keeps the security-relevant fields F (serving / neighbour L3 SINR, PDCP throughput, delay, volume,
            RLC buffer, PRB usage) and discards the rest;
  normalize builds one JSON event per (UE, measurement) with the IMSI (from the KPM UE container, mapped through the
            items that carry the IMSI in their name), the cell, the simulation time of the E2 report (KPM header)
            and the wall-clock arrival at the xApp;
  forward   posts the events to the Splunk HEC every BATCH_MS of wall-clock time (newline-separated JSON).
Optional --local-rules: the same two persistence rules as the SIEM (flood per UE on 1 s PDCP throughput, jamming
per run on low-SINR reports) evaluated here, at the RIC side, and posted as alert events (reviewer R2.4).

env: HEC_URL (default https://127.0.0.1:8088), HEC_TOKEN (required unless --dry-run), HEC_INDEX (default siem_live)
usage: agent_forwarder_live.py <kpimon.csv> --run <name> [--cond c --seed s] [--done-file f] [--dry-run out.jsonl]
       [--local-rules --theta 4812.16 --k 3 --nal 11 --gamma -12 --flood-from 10]"""
import argparse, collections, json, os, re, ssl, sys, time, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("log"); ap.add_argument("--run", required=True)
ap.add_argument("--cond", default=""); ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--done-file", default=None, help="stop when this file exists and the log has been idle for --idle s")
ap.add_argument("--idle", type=float, default=5.0)
ap.add_argument("--batch-ms", type=float, default=50.0)
ap.add_argument("--dry-run", default=None, help="write the HEC payload lines to this file instead of posting")
ap.add_argument("--local-rules", action="store_true")
ap.add_argument("--theta", type=float, default=4812.16); ap.add_argument("--k", type=int, default=3)
ap.add_argument("--nal", type=int, default=11); ap.add_argument("--gamma", type=float, default=-12.0)
ap.add_argument("--flood-from", type=float, default=10.0)
ap.add_argument("--period-ms", type=float, default=50.0, help="E2 KPM reporting period in simulation time")
ap.add_argument("--k0", type=int, default=0, help="reports per node missed before the subscription")
a = ap.parse_args()

URL = os.environ.get("HEC_URL", "https://127.0.0.1:8088").rstrip("/") + "/services/collector/event"
TOKEN = os.environ.get("HEC_TOKEN", "")
INDEX = os.environ.get("HEC_INDEX", "siem_live")
if not a.dry_run and not TOKEN:
    sys.exit("set HEC_TOKEN in this shell first (export HEC_TOKEN=...), or use --dry-run")
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
DRY = open(a.dry_run, "w") if a.dry_run else None

def post(lines):
    if not lines:
        return
    body = "\n".join(lines)
    if DRY:
        DRY.write(body + "\n"); DRY.flush(); return
    req = urllib.request.Request(URL, data=body.encode(), headers={"Authorization": "Splunk " + TOKEN})
    for i in range(5):
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
                if r.status == 200:
                    return
        except Exception as e:
            print("HEC retry", i, e, file=sys.stderr); time.sleep(0.2)
    sys.exit("HEC post failed 5 times")

# ---- field selection F (Algorithm 1) ----
SEL = {
    "DRB.PdcpSduBitRateDl.UEID": "pdcp_thr_kbps",
    "DRB.PdcpSduDelayDl.UEID": "pdcp_delay_ms",
    "DRB.PdcpSduVolumeDl_Filter.UEID": "pdcp_vol",
    "DRB.BufferSize.Qos.UEID": "rlc_buffer",
    "RRU.PrbUsedDl.UEID": "prb_used_dl",
}
RX_SERV = re.compile(r"^L3servingSINR3gpp_cell_(\d+)_UEID_(\d+)$")
RX_NEIGH = re.compile(r"^L3neighSINRListOf_UEID_(\d+)_of_Cell_(\d+)$")
amf2imsi = {}
pending = collections.defaultdict(list)          # amf -> events waiting for the IMSI mapping
cur_ind = {}                                      # node -> header time of the indication being read
ind_count = collections.Counter()                 # (node, first item of the indication) -> indications received
node_seq = ind_count

def sim_ms(node, h, name):
    """Simulation time of a report. In live mode ns-O-RAN stamps the KPM header with wall-clock time, so the
    simulation time is rebuilt from report counts. Every E2 node sends several indication types (DU, CU-UP, CU-CP),
    each once per PERIOD_MS of simulation time, and all of them for a given instant at nearly the same wall-clock
    time (the simulator runs ~15x slower than real time). An indication type is identified by (node, first item);
    a report gets (largest indication count of any type so far - 1 + K0) x PERIOD_MS.
    K0 = reports missed before the first subscription (estimated after the run: simTime/PERIOD - largest count)."""
    if cur_ind.get(node) != h:
        cur_ind[node] = h
        ind_count[(node, name)] += 1
    return (max(ind_count.values()) - 1 + a.k0) * a.period_ms

def amf_to_imsi(amf):
    """ns-O-RAN fills the AMF UE NGAP ID with the IMSI string read as a little-endian integer ("00010" -> UE 10)"""
    try:
        v = int(amf)
        if v <= 0:
            return None
        txt = v.to_bytes(8, "little").rstrip(b"\0").decode("ascii")
        return int(txt) if txt.isdigit() else None
    except (ValueError, OverflowError, UnicodeDecodeError):
        return None

# ---- RIC-side rules (optional) ----
thr = collections.defaultdict(lambda: collections.defaultdict(list))   # ue -> w -> values
low = collections.defaultdict(int)                                      # w -> low-SINR serving reports
done_w = -1; alerted = set(); hist_f = collections.defaultdict(dict); hist_j = {}

def newest_w():
    """index of the newest 1 s window seen so far (windows before it are complete)"""
    ws = list(low) + [w for d in thr.values() for w in d]
    return max(ws) if ws else -1

def close_windows(upto_w, now):
    """evaluate the persistence rules on every 1 s window that is complete (< upto_w)"""
    global done_w
    out = []
    for w in range(done_w + 1, upto_w):
        hist_j[w] = low.get(w, 0)
        ws = list(range(w - a.k + 1, w + 1))
        if ("jam",) not in alerted and all(hist_j.get(x, -1) >= a.nal for x in ws):
            alerted.add(("jam",))
            out.append(dict(rule="jamming", w_alarm=w, k=a.k, nal=a.nal))
        for ue, wins in thr.items():
            if w in wins:
                hist_f[ue][w] = sum(wins[w]) / len(wins[w])
            if ("flood", ue) in alerted or w < a.flood_from + a.k - 1:
                continue
            if all(hist_f[ue].get(x, -1) > a.theta for x in ws):
                alerted.add(("flood", ue))
                out.append(dict(rule="flood", ue_id=ue, w_alarm=w, k=a.k, theta_kbps=a.theta))
    done_w = max(done_w, upto_w - 1)
    return [json.dumps({"time": round(now, 3), "index": INDEX, "sourcetype": "_json", "source": "ric_local_alert",
                        "event": dict(e, run=a.run, cond=a.cond, seed=a.seed, sent=round(now, 6))}) for e in out]

def event(ev, t_arr, now):
    ev.update(run=a.run, cond=a.cond, seed=a.seed, t_arr=round(t_arr, 6), sent=round(now, 6))
    return json.dumps({"time": round(t_arr, 6), "index": INDEX, "sourcetype": "_json", "source": "kpimon_live", "event": ev})

def release(amf, imsi, now, batch):
    for ev, ta in pending.pop(amf, []):
        ev["ue_id"] = imsi
        batch.append(event(ev, ta, now))
        if "pdcp_thr_kbps" in ev:
            thr[imsi][int(ev["t_ms"] // 1000)].append(ev["pdcp_thr_kbps"])

def identity_mapping():
    """True when every learned pair has ue_amf == IMSI: then an unseen amf is taken as the IMSI itself"""
    return len(amf2imsi) >= 3 and all(int(k) == v for k, v in amf2imsi.items())

def learn(amf, imsi, now, batch):
    if amf != "0" and amf not in amf2imsi:
        amf2imsi[amf] = imsi
        release(amf, imsi, now, batch)
        if identity_mapping():
            for other in list(pending):
                if other != "0":
                    release(other, int(other), now, batch)

def handle(line, now, batch):
    p = line.rstrip("\n").split(",")
    if len(p) < 6 or not p[0].isdigit():
        return
    t_arr = int(p[0]) / 1e6; h = int(p[1]); node = int(p[2]); amf = p[3]; name = p[4]; vals = p[5:]
    t = sim_ms(node, h, name)
    e2_ms = round((int(p[0]) - h) / 1000.0, 3) if h > 10 ** 15 else None   # E2 node send -> xApp arrival (us clock)
    seq = max(ind_count.values())
    m = RX_SERV.match(name)
    if m:
        cell, imsi = int(m.group(1)), int(m.group(2))
        learn(amf, imsi, now, batch)
        s = float(vals[0])
        batch.append(event(dict(t_ms=round(t, 1), node=node, seq=seq, e2_ms=e2_ms, ue_id=imsi, cell=cell, metric_type="serving", sinr_db=s), t_arr, now))
        if s < a.gamma:
            low[int(t // 1000)] += 1
        return
    m = RX_NEIGH.match(name)
    if m:
        imsi, cell = int(m.group(1)), int(m.group(2))
        learn(amf, imsi, now, batch)
        for j in range(0, len(vals) - 1, 2):
            batch.append(event(dict(t_ms=round(t, 1), node=node, seq=seq, e2_ms=e2_ms, ue_id=imsi, cell=cell, metric_type="neighbor",
                                    neighbor_cell_id=int(float(vals[j + 1])), sinr_db=float(vals[j])), t_arr, now))
        return
    if name in SEL:
        ev = dict(t_ms=round(t, 1), node=node, seq=seq, e2_ms=e2_ms, ue_amf=amf, **{SEL[name]: float(vals[0])})
        imsi = amf2imsi.get(amf, amf_to_imsi(amf))
        if imsi is not None:
            ev["ue_id"] = imsi; batch.append(event(ev, t_arr, now))
            if SEL[name] == "pdcp_thr_kbps":
                thr[ev["ue_id"]][int(t // 1000)].append(ev["pdcp_thr_kbps"])
        else:
            pending[amf].append((ev, t_arr))

def main():
    while not os.path.exists(a.log):
        time.sleep(0.05)
    f = open(a.log)
    buf, batch, n_ev, n_post = "", [], 0, 0
    last_data = time.time(); next_post = time.time() + a.batch_ms / 1000
    while True:
        chunk = f.read()
        now = time.time()
        if chunk:
            buf += chunk; last_data = now
            *lines, buf = buf.split("\n")
            for ln in lines:
                handle(ln, now, batch)
        if a.local_rules and node_seq:
            # windows strictly before the window of the newest report are complete
            batch.extend(close_windows(newest_w(), now))
        if now >= next_post:
            if batch:
                post(batch); n_ev += len(batch); n_post += 1; batch = []
            next_post = now + a.batch_ms / 1000
        if a.done_file and os.path.exists(a.done_file) and now - last_data > a.idle:
            break
        time.sleep(0.005)
    if a.local_rules and node_seq:
        batch.extend(close_windows(newest_w() + 1, time.time()))
    for amf, evs in pending.items():
        for ev, ta in evs:
            ev["ue_id"] = None; batch.append(event(ev, ta, time.time()))
    post(batch); n_ev += len(batch)
    top = max(ind_count.values()) if ind_count else 0
    print(f"[forwarder] indication types {len(ind_count)}, largest count {top} (K0 estimate = simTime/{a.period_ms/1000:g} s - {top})", flush=True)
    print(f"[forwarder] {n_ev} events in {n_post + 1} posts; amf->IMSI {len(amf2imsi)} UEs; "
          f"unmapped amf {sorted(pending)}; alerts {sorted(alerted)}", flush=True)

main()
