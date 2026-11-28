#!/bin/bash
# Live RIC -> SIEM test of the O-RAN-to-SIEM paper (reviewer R1.1, AE "end-to-end real-time").
# SIEM project only: own KPIMON xApp (xapp_siem_kpimon), own forwarder, own run folder ~/siem_live.
# Nothing of JamGuard is used or changed; FlexRIC is only used as installed (RIC binary + xApp library).
#
#   bash siem_live_run.sh pilot   build the xApp, one 12 s live run, forwarder in dry-run (no Splunk needed)
#   bash siem_live_run.sh full    live campaign posted to Splunk: jammer+flood seeds 6-10, controls seeds 6-8,
#                                 30 s simulated each (needs: export HEC_TOKEN=... ; optional HEC_URL, HEC_INDEX)
set -u
MODE=${1:-pilot}
D=${SIEM_D:-$(cd "$(dirname "$0")" && pwd)}   # folder of this script (sources, results)
X=~/oran-siem-ran-threat-detection/xapp
B=$(ls ~/ns-O-RAN-flexric/mmwave-LENA-oran/build/scratch/*scenario_anomaly_ue*-optimized 2>/dev/null | head -1)
RIC=~/flexric/build/examples/ric/nearRT-RIC
if pgrep -x nearRT-RIC >/dev/null || pgrep -f 'scenario_.*-optimized' >/dev/null || pgrep -f 'build/.*/xapp_[a-z_]*$' >/dev/null; then
  echo "STOP: a RIC, xApp or ns-3 run is active (pgrep). Stop it first."; exit 1; fi
for f in "$B" "$RIC"; do [ -x "$f" ] || { echo "STOP: not found: $f"; exit 1; }; done
mkdir -p $X && cp $D/xapp_siem_kpimon.c $D/build_siem_kpimon.py $D/agent_forwarder_live.py $D/summarize_dump2.py $X/
if [ ! -x $X/build/xapp_siem_kpimon ] || [ $X/xapp_siem_kpimon.c -nt $X/build/xapp_siem_kpimon ]; then
  python3 $X/build_siem_kpimon.py $X/xapp_siem_kpimon.c $X/build/xapp_siem_kpimon || {
    cp $X/build/build_error.txt $D/ 2>/dev/null; echo "build log copied to $D/build_error.txt"; exit 1; }
fi
if [ "$MODE" = full ]; then
  [ -n "${HEC_TOKEN:-}" ] || { echo "STOP: export HEC_TOKEN=<your HEC token> in this shell first"; exit 1; }
  H=${HEC_URL:-https://127.0.0.1:8088}
  curl -sk "$H/services/collector/health" | grep -qi healthy || { echo "STOP: Splunk HEC not reachable at $H"; exit 1; }
  JOBS="a10j50:6 a10j50:7 a10j50:8 a10j50:9 a10j50:10 ctrl:6 ctrl:7 ctrl:8"; SIM=30; FW=""
else
  JOBS="a10j50:6"; SIM=12; FW="--dry-run"
fi
TAG=$(date +%m%d_%H%M); OUT=$D/live_${MODE}_$TAG; mkdir -p $OUT
for job in $JOBS; do
  cond=${job%%:*}; seed=${job##*:}
  if [ $cond = a10j50 ]; then NSA="--anomalyOn=1 --attackRateMbps=10 --attackStart=10 --jammerOn=1 --jammerPowerDbm=50"
  else NSA="--anomalyOn=0 --jammerOn=0"; fi
  [ "$MODE" = pilot ] && NSA="${NSA/attackStart=10/attackStart=4}"
  R=~/siem_live/${MODE}_${TAG}/${cond}_r${seed}; mkdir -p $R && cd $R || exit 1
  echo "=== $cond seed $seed -> $R"
  $RIC > ric.log 2>&1 & RP=$!
  sleep 3
  T0=$(date +%s.%N)
  $B --RngRun=$seed $NSA --simTime=$SIM --enableE2FileLogging=0 --e2TermIp=127.0.0.1 \
     --indicationPeriodicity=0.05 --enableTraces=0 > ns3.log 2>&1 & NS=$!
  sleep 5
  SIEM_KPIMON_LOG=$R/kpimon.csv $X/build/xapp_siem_kpimon > xapp.log 2>&1 & XA=$!
  if [ "$MODE" = full ]; then
    python3 -I $X/agent_forwarder_live.py $R/kpimon.csv --run live_${cond}_r${seed}_$TAG --cond $cond --seed $seed \
       --done-file $R/ns3.done --local-rules --flood-from 10 > forwarder.log 2>&1 & FP=$!
  else
    python3 -I $X/agent_forwarder_live.py $R/kpimon.csv --run pilot --cond $cond --seed $seed --done-file $R/ns3.done \
       --dry-run $R/hec_payload.jsonl --local-rules --flood-from 4 > forwarder.log 2>&1 & FP=$!
  fi
  wait $NS; echo "ns-3 exit $? after $(python3 -c "import time;print(round(time.time()-$T0,1))") s wall for $SIM s simulated"
  touch $R/ns3.done
  sleep 2; kill -TERM $XA 2>/dev/null
  for i in $(seq 50); do kill -0 $XA 2>/dev/null || break; sleep 0.2; done; kill -9 $XA 2>/dev/null
  wait $FP; kill $RP 2>/dev/null; sleep 1; kill -9 $RP 2>/dev/null; wait $RP $XA 2>/dev/null
  tail -2 xapp.log; tail -3 forwarder.log
  python3 $X/summarize_dump2.py $R/kpimon.csv > summary.txt 2>&1; head -12 summary.txt
  mkdir -p $OUT/${cond}_r${seed}; cp summary.txt forwarder.log xapp.log $OUT/${cond}_r${seed}/
  head -3000 kpimon.csv > $OUT/${cond}_r${seed}/kpimon_head.csv
  [ -f hec_payload.jsonl ] && head -2000 hec_payload.jsonl > $OUT/${cond}_r${seed}/hec_payload_head.jsonl
done
echo "results in $OUT"
