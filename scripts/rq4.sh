#!/usr/bin/env bash
# RQ4 end to end on one machine: Fabric test network, listener, client load,
# operator epochs, settlement on a local Anvil chain.
# usage: scripts/rq4.sh TEST_NETWORK_DIR AREA_DIR RATE DURATION B L Q
set -euo pipefail
TN=${1:?test-network}; AREA=${2:?area}; RATE=${3:-5}; DUR=${4:-5m}; B=${5:-8}; L=${6:-4}; Q=${7:-8}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=$ROOT/data/run; mkdir -p "$RUN" "$ROOT/results"
cd "$ROOT"
go run ./cmd/epoch -mode setup -b "$B" -l "$L" -q "$Q" -classes 0,1 -sol contracts/src/generated -out results/rq4_setup.csv
(cd fabapp && go run ./cmd/client -mode prepare -area "$AREA" -keys ../keys -world "$RUN" -classes 0,1 -plots "$Q")
scripts/fabric.sh "$TN"
NU=$(python3 -c "import json;print(json.load(open('$RUN/world.json'))['Nu'])")
# three checkpoint signers (local test keys)
SIGNERS=$(python3 -c "import os;print(''.join(os.urandom(32).hex() for _ in range(3)))")
(cd fabapp && go run ./cmd/listener -tn "$TN" -log "$RUN/log.jsonl" -ck "$RUN/checkpoints.jsonl" -nu "$NU" -signers "$SIGNERS" -blocks 20 -maxrec $((L*B)) -maxplots "$Q") &
LPID=$!
(cd fabapp && go run ./cmd/client -mode load -tn "$TN" -world "$RUN" -rate "$RATE" -dur "$DUR" -out "$ROOT/results/rq4_latency_r${RATE}.csv")
sleep 30; kill $LPID || true
E=$(wc -l < "$RUN/checkpoints.jsonl")
for e in $(seq 1 "$E"); do
  go run ./cmd/epoch -mode log -epoch "$e" -b "$B" -l "$L" -q "$Q" -classes 0,1 -log "$RUN/log.jsonl" -ck "$RUN/checkpoints.jsonl" \
     -world "$RUN/world.json" -calldata "contracts/fixtures" -out "results/rq4_epochs_r${RATE}.csv" || echo "epoch $e failed"
done
(cd contracts && forge test -vv | tee "$ROOT/results/rq4_forge.txt")
