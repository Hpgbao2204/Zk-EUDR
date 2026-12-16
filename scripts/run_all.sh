#!/usr/bin/env bash
# Runbook for the ZK-EUDR experiments in WSL. Run one stage at a time:
#   scripts/run_all.sh <stage>
# Stages (in order): check pyenv test areas rq1 rq3 rq2keys rq2d1 rq2docker epoch rq4
# Review stages: review (cross-tile, oracle, GDAL, per-cell baseline, confusion counts), rq4live,
#   rq2repeat, replay, ablsize, artifact, zkvm, fuzz, epcis, rq1area
# Logs go to results/logs/<stage>.log; CSVs to results/. Data is read from ../data.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DATA=$(cd "$ROOT/../data" && pwd)
RAW=$DATA/raw
AREAS=$DATA/areas
cd "$ROOT"
mkdir -p results/logs keys "$AREAS"
stage=${1:?stage}
log=results/logs/$stage.log
exec > >(tee -a "$log") 2>&1
echo "=== $stage $(date -Is) on $(nproc) cpus, $(free -g | awk '/Mem/{print $2}') GB"
PY=$ROOT/env/py/bin/python
best_area() { # the real area with most plots, else synth
  local best=synth n=0
  for a in ro to es; do
    [ -f "$AREAS/$a/plots.jsonl" ] || continue
    m=$(wc -l < "$AREAS/$a/plots.jsonl"); [ "$m" -gt "$n" ] && best=$a && n=$m
  done
  echo "$AREAS/$best"
}
case $stage in
check)
  go version; docker version --format '{{.Server.Version}}' && docker run --rm hello-world | head -2
  forge --version; anvil --version | head -1
  ls tools/fabric-samples/bin; ls tools/fabric-samples/test-network/network.sh
  ls "$RAW"/car "$RAW"/gfc2020 "$RAW"/hansen | head -40
  $PY -c "import geopandas, rasterio; print('python ok')" || echo "python env missing: run stage pyenv"
  df -h "$ROOT" | tail -1 ;;
pyenv)
  rm -rf env/py.broken; [ -d env/py ] && mv env/py env/py.broken
  python3 -m venv env/py && env/py/bin/pip install -q geopandas shapely pyproj rasterio numpy pandas pyogrio && echo "python env ready" ;;
test)
  time go test ./... ; (cd chaincode && time go test ./...); (cd fabapp && go build ./... && echo fabapp ok)
  (cd contracts && { [ -d lib/forge-std ] || forge install foundry-rs/forge-std --no-git; } && forge test -vv) ;;
areas)
  # GFC2020 V4 has 12000 cells per degree; 0.93867 deg = 11264 cells = 44 tiles of 256,
  # the map shape the CellCover classes are compiled for (map tree depth 19)
  go run ./cmd/synth -out "$AREAS/synth" -n 2000
  for s in ro to es; do
    [ -f "$RAW/car/sicar_imoveis_$s.shp" ] || continue
    $PY scripts/prep_area.py --auto --gfc "$RAW"/gfc2020/*.tif --loss "$RAW"/hansen/*lossyear*.tif \
      --car "$RAW/car/sicar_imoveis_$s.shp" --size 0.9386666667 --out "$AREAS/$s"
  done ;;
rq1)
  for a in "$AREAS"/*/; do n=$(basename "$a"); go run ./cmd/rq1 -area "$a" -name "$n" -out "results/rq1_$n.csv"; done ;;
rq3)
  go run ./cmd/rq3 -out results/rq3_attacks.csv ;;
rq2keys)   # long: compiles and sets up Groth16 and PLONK keys for classes 0-3
  go build -o bin/provebench ./cmd/provebench
  for c in 0 1 2 3; do for be in groth16 plonk; do
    /usr/bin/time -v bin/provebench -mode setup -class $c -backend $be -keys keys -out results/setup.csv 2>&1 | grep -E "setup|Maximum resident|Elapsed|Killed|error"
  done; done ;;
rq2d1)
  A=$(best_area); go build -o bin/provebench ./cmd/provebench
  for c in 0 1 2 3; do
    bin/provebench -mode witness -class $c -area "$A" -n 20 -keys keys
    for be in groth16 plonk; do bin/provebench -mode prove -class $c -backend $be -keys keys -area "$(basename "$A")" -label D1 -out "results/rq2_$(basename "$A").csv"; done
  done ;;
rq2docker)
  A=$(best_area); scripts/rq2.sh "$A" 20 "0 1 2 3" ;;
epoch)     # long: batch, BW6 aggregator and BN254 wrap keys (wrap ~5.9M constraints)
  A=$(best_area)
  /usr/bin/time -v go run ./cmd/epoch -mode setup -b 8 -l 4 -q 8 -classes 0,1 -sol contracts/src/generated -out results/rq4_setup.csv 2>&1 | grep -vE "DBG"
  go run ./cmd/epoch -mode run -b 8 -l 4 -q 8 -classes 0,1 -area "$A" -m 2 -calldata contracts/fixtures -out results/rq4_epochs.csv 2>&1 | grep -v DBG
  (cd contracts && forge test -vv) ;;
rq4)
  A=$(best_area); scripts/rq4.sh "$ROOT/tools/fabric-samples/test-network" "$A" 5 3m 8 4 8 ;;
review)    # minutes: RQ1 checks asked by the review; aggregates only in results/
  go test ./circuits/cellcover -run 'TestCrossTile' -v -count=1 | tee results/review_tests.txt
  go test ./circuits/batch -run 'TestHarvestLotAcrossMapUpdate' -v -count=1 | tee -a results/review_tests.txt
  go test ./circuits/percell ./internal/geom -count=1 | tee -a results/review_tests.txt
  rm -f results/rq1_check.jsonl results/rq1_gdal.jsonl
  mkdir -p "$DATA/local"
  for a in "$AREAS"/*/; do n=$(basename "$a")
    go run ./cmd/rq1check -area "$a" -name "$n" -sample 300 -out results/rq1_check.jsonl -runs "$DATA/local/runs_$n.jsonl"
    $PY scripts/rq1_gdal.py "$a" "$DATA/local/runs_$n.jsonl" "$n" results/rq1_gdal.jsonl
  done
  go run ./cmd/percellsize -out results/percell.json 2>&1 | grep -v INF
  $PY scripts/rq1_extra.py --raw "$RAW" --areas "$AREAS" --results results ;;
rq2repeat) # hours: Groth16 on D1 and D2, classes 0-4, three repetitions, failures kept as rows
  A=$(best_area)
  for r in 1 2 3; do RQ2_BACKENDS=groth16 RQ2_DEVICES="D2 4 8g" RQ2_OUT="$ROOT/results/rq2_repeat_r$r.csv" scripts/rq2.sh "$A" 20 "0 1 2 3 4"; done ;;
replay)    # ~10 min: two real epochs across a map update, then the Foundry replay and baseline tests
  A=$(best_area)
  bin_epoch=bin/epoch; go build -o $bin_epoch ./cmd/epoch
  $bin_epoch -mode replay -keys keys -area "$A" -classes 0,1 -calldata contracts/fixtures -out results/replay_stages.csv
  (cd contracts && { forge test --match-contract ReplayTest -vv | tee ../results/replay_forge.txt; forge test --match-contract SettlementBaselines -vv | tee ../results/baselines_forge.txt; }) ;;
rq4live06) # rerun of the 0.6 records/s point only
  A=$(best_area); scripts/rq4live.sh "$ROOT/tools/fabric-samples/test-network" "$A" 0.6 15m 8 4 8 ;;
ablsize)   # minutes: constraint cost of each mechanism and of a depth-128 state tree
  go run ./cmd/ablsize -out results/ablation_size.json ;;
artifact)  # anonymised review artifact in build/artifact
  scripts/artifact.sh ;;
rq4live)   # hours: operator proves epochs while the load runs, below / near / above capacity
  A=$(best_area)
  for r in 0.2 0.3 0.6; do scripts/rq4live.sh "$ROOT/tools/fabric-samples/test-network" "$A" "$r" 15m 8 4 8; done ;;
zkvm)      # ~1-2 h: SP1 zkVM baseline of CellCover (cycles for 20 plots/class, 3 compressed proofs/class)
  A=$(best_area); scripts/zkvm.sh "$A" 20 3 "0 1 2 3 4" ;;
fuzz)      # ~2-3 h CPU: 100k synthetic polygons vs an independent oracle, 1000 plots x 10 witness mutations
  go run ./cmd/fuzzcc -geo 12500 -circ 1000 -out results/fuzz.json ;;
epcis)     # seconds: EPCIS 2.0 events and TRACES DDS v4 messages for the synthetic area, validated against the official schemas
  PY=$PY scripts/epcis.sh "$AREAS/synth" ;;
rq1area)   # minutes: forest touched by flagged and missed plots as contact, union of cells and exact intersection
  rm -f results/rq1_area.jsonl
  for a in ro:-10 to:-12 es:-20 synth:-11; do go run ./cmd/rq1area -area "$AREAS/${a%%:*}" -name "${a%%:*}" -lat0 "${a#*:}" -out results/rq1_area.jsonl; done ;;
*) echo "unknown stage"; exit 1 ;;
esac
echo "=== $stage done $(date -Is)"
