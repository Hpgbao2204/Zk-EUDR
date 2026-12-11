#!/usr/bin/env bash
# RQ4 under live load: the operator proves each epoch as soon as its checkpoint
# is signed, while the client keeps submitting at RATE records/s. Records the
# start and end of every epoch proof, so that commit-to-proof latency and the
# backlog can be measured (scripts/rq4live_agg.py). Run it below, near and
# above the operator capacity (about 0.28 records/s for one laptop), e.g.
#   for r in 0.2 0.3 0.6; do scripts/rq4live.sh TN AREA $r 15m; done
# usage: scripts/rq4live.sh TEST_NETWORK_DIR AREA_DIR RATE DURATION [B L Q]
set -euo pipefail
TN=${1:?test-network}; AREA=${2:?area}; RATE=${3:?rate}; DUR=${4:-15m}; B=${5:-8}; L=${6:-4}; Q=${7:-8}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=$ROOT/data/run_live_r$RATE; rm -rf "$RUN"; mkdir -p "$RUN" "$ROOT/results" "$ROOT/bin"
cd "$ROOT"
go build -o bin/epoch ./cmd/epoch
# keys are reused when present
[ -d "keys/agg-b$B-l$L-q$Q-c01" ] || bin/epoch -mode setup -b "$B" -l "$L" -q "$Q" -classes 0,1 -sol contracts/src/generated -out results/rq4_setup.csv
(cd fabapp && go run ./cmd/client -mode prepare -area "$AREA" -keys ../keys -world "$RUN" -classes 0,1 -plots "$Q")
scripts/fabric.sh "$TN"
NU=$(python3 -c "import json;print(json.load(open('$RUN/world.json'))['Nu'])")
SIGNERS=$(python3 -c "import os;print(''.join(os.urandom(32).hex() for _ in range(3)))")
(cd fabapp && go run ./cmd/listener -tn "$TN" -log "$RUN/log.jsonl" -ck "$RUN/checkpoints.jsonl" -nu "$NU" -signers "$SIGNERS" -blocks 20 -maxrec $((L*B)) -maxplots "$Q") &
LPID=$!
OPS=results/rq4live_ops_r$RATE.csv
echo "epoch,start_ms,end_ms,ok" > "$OPS"
touch "$RUN/checkpoints.jsonl" "$RUN/load.done"; rm -f "$RUN/load.done"
operator() {
  local e=1
  while :; do
    local n; n=$(wc -l < "$RUN/checkpoints.jsonl")
    if [ "$e" -le "$n" ]; then
      local t0 t1 ok=1; t0=$(date +%s%3N)
      bin/epoch -mode log -epoch "$e" -b "$B" -l "$L" -q "$Q" -classes 0,1 -log "$RUN/log.jsonl" -ck "$RUN/checkpoints.jsonl" \
        -world "$RUN/world.json" -calldata "$RUN/calldata" -out "results/rq4live_epochs_r$RATE.csv" >/dev/null 2>&1 || ok=0
      t1=$(date +%s%3N); echo "$e,$t0,$t1,$ok" >> "$OPS"; e=$((e+1))
    elif [ -f "$RUN/load.done" ]; then
      break
    else
      sleep 2
    fi
  done
}
operator &
OPID=$!
(cd fabapp && go run ./cmd/client -mode load -tn "$TN" -world "$RUN" -rate "$RATE" -dur "$DUR" -out "$ROOT/results/rq4live_latency_r$RATE.csv")
date +%s%3N > "$RUN/load.end_ms"
sleep 30; kill $LPID || true
touch "$RUN/load.done"
wait $OPID
cp "$RUN/log.jsonl" "results/rq4live_log_r$RATE.jsonl"; cp "$RUN/checkpoints.jsonl" "results/rq4live_ck_r$RATE.jsonl"; cp "$RUN/load.end_ms" "results/rq4live_end_r$RATE.txt"
PY=${PY:-$ROOT/env/py/bin/python}; [ -x "$PY" ] || PY=python3
"$PY" scripts/rq4live_agg.py results "$RATE"
