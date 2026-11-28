#!/usr/bin/env python3
"""Summary of an xapp_siem_kpimon log (t_arr_us,hdr_t,node,ue_amf,meas_name,values...): arrival times, header clock,
UE-id mapping, per-UE PDCP availability."""
import sys, re, collections, statistics as st
L = [l.rstrip('\n').split(',') for l in open(sys.argv[1])][1:]
L = [x for x in L if len(x) >= 6 and x[0].isdigit()]
if not L: sys.exit("no data lines")
print('dump2 lines', len(L))
ta = [int(x[0]) for x in L]; ht = [int(x[1]) for x in L]
print('wall-clock span of arrivals: %.1f s' % ((max(ta) - min(ta)) / 1e6))
hs = sorted(set(ht)); dif = [b - a for a, b in zip(hs, hs[1:])]
print('hdr_t: %d distinct, min %d max %d, span %d, typical steps %s' % (len(hs), hs[0], hs[-1], hs[-1] - hs[0],
      collections.Counter(dif).most_common(4)))
amf2imsi = collections.defaultdict(set)
for x in L:
    m = re.search(r'UEID_(\d+)', x[4])
    if m: amf2imsi[x[3]].add(int(m.group(1)))
print('amf -> IMSI (from items that name the IMSI):', {k: sorted(v) for k, v in sorted(amf2imsi.items())})
pd_ = [x for x in L if x[4] == 'DRB.PdcpSduBitRateDl.UEID']
print('PDCP bitrate items:', len(pd_), '| distinct amf', sorted({x[3] for x in pd_}), '| nodes', sorted({x[2] for x in pd_}))
print('PDCP items whose amf maps to an IMSI:', sum(1 for x in pd_ if x[3] in amf2imsi))
by = collections.defaultdict(list)
for x in pd_: by[x[3]].append(float(x[5]))
for k, v in sorted(by.items()): print('  amf %s: n=%d mean %.0f max %.0f kb/s' % (k, len(v), st.mean(v), max(v)))
nodes = collections.defaultdict(set)
for x in L: nodes[x[2]].add(re.sub(r'\d+', '#', x[4]))
for n, s in sorted(nodes.items()): print('node', n, ':', len(s), 'item patterns, e.g.', sorted(s)[:4])
