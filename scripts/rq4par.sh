#!/usr/bin/env bash
# RQ4 operator throughput: sequential vs parallel epoch proving on one machine.
# Epochs are independent once the log is checkpointed (each replays the log to
# its own start state), so P epochs can be proved at the same time; m is the
# number of batch-leaf provers inside one epoch.
#
# usage: scripts/rq4par.sh [EPOCHS] [CONFIGS]
#   CONFIGS: space separated P:m pairs, default "1:1 1:2 1:4 2:1 2:2"
# Reads data/run/{log,checkpoints}.jsonl and world.json from an rq4 run.
set -euo pipefail
NE=${1:-8}
CONFIGS=${2:-"1:1 1:2 1:4 2:1 2:2"}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=$ROOT/data/run
OUT=$ROOT/results/rq4par
mkdir -p "$OUT" "$ROOT/bin"
cd "$ROOT"
go build -o bin/epoch ./cmd/epoch
SUM=$ROOT/results/rq4_parallel.csv
[ -f "$SUM" ] || echo "P,m,epochs,records,wall_s,rec_per_s,peak_free_gb_min" > "$SUM"
# records in epochs 1..NE (from the checkpoints)
REC=$(python3 -c "
import json
n=[json.loads(l)['n'] for l in open('$RUN/checkpoints.jsonl')]
print(n[$NE-1])")
for cfg in $CONFIGS; do
  P=${cfg%:*}; m=${cfg#*:}
  csv=$OUT/P${P}_m${m}.csv; rm -f "$csv"
  echo "=== P=$P m=$m epochs 1..$NE ($REC records)"
  # sample the lowest free memory while the configuration runs
  rm -f "$OUT/.free"
  ( lo=99999999; while sleep 2; do f=$(free -m | awk '/Mem/{print $7}'); [ "$f" -lt "$lo" ] && lo=$f && echo "$lo" > "$OUT/.free"; done ) &
  MON=$!
  t0=$(date +%s.%N)
  seq 1 "$NE" | xargs -P "$P" -I{} sh -c \
    "bin/epoch -mode log -epoch {} -b 8 -l 4 -q 8 -m $m -classes 0,1 -label P${P}m${m}e{} \
       -log '$RUN/log.jsonl' -ck '$RUN/checkpoints.jsonl' -world '$RUN/world.json' -out '$csv' 2>&1 \
       | grep -v DBG | grep -E 'wrap|aggregate|batch-all|panic|Fatal|fail' || true"
  t1=$(date +%s.%N)
  kill $MON 2>/dev/null || true
  wall=$(python3 -c "print(f'{$t1-$t0:.1f}')")
  low=$(cat "$OUT/.free" 2>/dev/null || echo -1024)
  python3 -c "print(f'$P,$m,$NE,$REC,$wall,{$REC/$wall:.3f},{$low/1024:.1f}')" | tee -a "$SUM"
done
echo "summary in $SUM"
