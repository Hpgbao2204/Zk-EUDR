#!/usr/bin/env bash
# RQ2: CellCover proving on emulated edge devices.
# D1 = the host itself; D2-D4 = Docker containers with hard CPU/RAM limits and
# no swap. Per-core speed differences are applied afterwards (scripts/psi.py).
#
# usage: scripts/rq2.sh AREA_DIR [N_PER_CLASS] [CLASSES]
set -euo pipefail
AREA=${1:?area dir}
N=${2:-20}
CLASSES=${3:-"0 1 2 3"}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
KEYS=$ROOT/keys
OUT=${RQ2_OUT:-$ROOT/results/rq2_$(basename "$AREA").csv}
SKIP_D1=${SKIP_D1:-0}   # 1: only the device containers (D1 already measured)
mkdir -p "$ROOT/bin" "$ROOT/results"
(cd "$ROOT" && CGO_ENABLED=0 go build -o bin/provebench ./cmd/provebench)
docker build -q -t zkeudr-device -f "$ROOT/docker/Dockerfile.device" "$ROOT" >/dev/null

# name cpus memory (RQ2_DEVICES="D2 4 8g;D3 4 4g" overrides); backends (RQ2_BACKENDS)
IFS=';' read -r -a DEVICES <<<"${RQ2_DEVICES:-D2 4 8g;D3 4 4g;D4 2 1g}"
BACKENDS=${RQ2_BACKENDS:-groth16 plonk}

for c in $CLASSES; do
  for be in $BACKENDS; do
    "$ROOT/bin/provebench" -mode setup -class "$c" -backend "$be" -keys "$KEYS" -out "$ROOT/results/setup.csv"
  done
  "$ROOT/bin/provebench" -mode witness -class "$c" -area "$AREA" -n "$N" -keys "$KEYS"
  for be in $BACKENDS; do
    A=$(basename "$AREA")
    [ "$SKIP_D1" = 1 ] || "$ROOT/bin/provebench" -mode prove -class "$c" -backend "$be" -keys "$KEYS" -area "$A" -label D1 -out "$OUT" || true
    for d in "${DEVICES[@]}"; do
      read -r name cpus mem <<<"$d"
      # OOM kill (exit 137) is a result: the row is written as oom; other failures as fail.
      rc=0
      # a gateway tells the Go runtime its RAM (90%), so the GC collects before the cgroup kills it
      gml=$(( ${mem%g} * 1024 * 9 / 10 ))MiB
      docker run --rm --cpus="$cpus" --memory="$mem" --memory-swap="$mem" -e GOMEMLIMIT="$gml" \
        -v "$KEYS":/keys:ro -v "$ROOT/results":/results \
        zkeudr-device -mode prove -class "$c" -backend "$be" -keys /keys -area "$A" \
        -label "$name" -out "/results/$(basename "$OUT")" || rc=$?
      if [ "$rc" = 137 ]; then echo "$name,oom,class$c,$be,,,,,$cpus," >> "$OUT"
      elif [ "$rc" != 0 ]; then echo "$name,fail$rc,class$c,$be,,,,,$cpus," >> "$OUT"; fi
    done
  done
done
echo "results in $OUT"
