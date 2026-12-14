#!/bin/bash
# Reviewer R1.4 (O-RAN-to-SIEM paper, SIEM project only): SIMULATED, not injected, non-malicious low SINR.
# Same ns-3 scenario as the joint triage (scenario_anomaly_ue), flood off, offline KPM file logging, no RIC.
#   base   : paper deployment (4 gNBs, ISD 200 m, 10 UEs)                    - reference
#   sparse : ISD 400 m (gNBs far apart)  -> poor coverage, cell-edge UEs    - "poor coverage"
#   dense  : 30 UEs                      -> more load in every cell          - "legitimate co-channel interference"
# 3GPP UMi shadowing and blockage are enabled in all of them (fading/blockage), as in the paper.
# Per deployment: jammer-free controls seeds 1-15 (1-5 tuning, 6-15 test) + 50 dBm jammer seeds 6-15, 30 s each.
# Nothing is configured or rebuilt; only command-line/global values of the existing binary are used.
#   bash lowsinr_campaign.sh pilot   4 short runs (3 s) to check logs and estimate the time  (~5 min)
#   bash lowsinr_campaign.sh full    the campaign (75 runs, resumable: finished runs are skipped)
set -u
MODE=${1:-pilot}; export P=${P:-6}
export D=/mnt/c/Users/steve/NS-oran/review_2026/exp_lowsinr
export B=$(ls ~/ns-O-RAN-flexric/mmwave-LENA-oran/build/scratch/*scenario_anomaly_ue*-optimized 2>/dev/null | head -1)
[ -x "$B" ] || { echo "STOP: scenario_anomaly_ue binary not found"; exit 1; }
if pgrep -f 'scenario_.*-optimized' >/dev/null || pgrep -x nearRT-RIC >/dev/null; then
  echo "STOP: an ns-3 run or the RIC is active (pgrep). Stop it first."; exit 1; fi
export ROOT=~/lowsinr_runs/$MODE; mkdir -p $ROOT $D
JOBS=$ROOT/jobs.txt; : > $JOBS
# name | extra args | jammer x | jammer y   (jammer ~14 m from a gNB, as in the paper)
DEPS="base||710|510 sparse|--IntersideDistanceCells=400|890|510 dense|--N_Ues=30|710|510"
if [ "$MODE" = full ]; then
  SIM=30
  for d in $DEPS; do
    for s in $(seq 1 15); do echo "$d|ctrl|$s|$SIM" >> $JOBS; done
    for s in $(seq 6 15); do echo "$d|jam50|$s|$SIM" >> $JOBS; done
  done
else
  SIM=3
  for d in $DEPS; do echo "$d|ctrl|1|$SIM" >> $JOBS; done
  echo "sparse|--IntersideDistanceCells=400|890|510|jam50|6|$SIM" >> $JOBS
fi
run_one() {
  IFS='|' read -r dep extra jx jy cond seed sim <<< "$1"
  R=$ROOT/$dep/${cond}_r$seed
  [ -f $R/done ] && { echo "skip $dep $cond $seed (done)"; return 0; }
  rm -rf $R; mkdir -p $R; cd $R || return 1
  if [ $cond = jam50 ]; then J="--jammerOn=1 --jammerPowerDbm=50 --jammerX=$jx --jammerY=$jy"; else J="--jammerOn=0"; fi
  t0=$(date +%s)
  TM=""; [ -x /usr/bin/time ] && TM="/usr/bin/time -f %M -o maxrss_kb.txt"
  $TM $B --RngRun=$seed --anomalyOn=0 $J $extra --simTime=$sim --enableE2FileLogging=1 --enableTraces=0 > ns3.log 2>&1
  rc=$?
  MB=$( [ -f maxrss_kb.txt ] && echo "$(( $(tail -1 maxrss_kb.txt) / 1024 ))MB" || echo "n/a" )
  gzip -q du-cell-*.txt cu-up-cell-*.txt 2>/dev/null   # only the CU-CP (SINR) reports are analysed; keep the rest compressed
  echo "$(date +%H:%M) $dep $cond seed $seed rc=$rc wall=$(( $(date +%s) - t0 ))s sim=${sim}s ram=$MB" | tee -a $ROOT/progress.log
  [ $rc = 0 ] && touch done
}
export -f run_one
echo "mode $MODE: $(wc -l < $JOBS) runs, $P in parallel, run folders in $ROOT"
T0=$(date +%s)
tr '\n' '\0' < $JOBS | xargs -0 -P $P -I{} bash -c 'run_one "$1"' _ {}
echo "finished in $(( ($(date +%s) - T0) / 60 )) min; failed runs: $(grep -vc 'rc=0' $ROOT/progress.log)"
python3 $D/lowsinr_eval.py $ROOT $MODE 2>&1 | tee $D/lowsinr_${MODE}_output.txt
