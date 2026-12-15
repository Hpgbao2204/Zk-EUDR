#!/usr/bin/env bash
# zkVM baseline: CellCover as an SP1 RISC-V program (zkvm/), on the same plots as RQ2.
#   scripts/zkvm.sh AREA_DIR [N_EXEC] [N_PROVE] [CLASSES]
# Executes N_EXEC plots per class (cycle counts) and proves N_PROVE of them (compressed STARK),
# appending rows to results/zkvm.csv. A killed or failed proof is kept as a row with verify_ok=fail.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
AREA=${1:?area dir}; NE=${2:-20}; NP=${3:-3}; CLASSES=${4:-"0 1 2 3 4"}
OUT=${ZKVM_OUT:-$ROOT/results/zkvm.csv}
export PATH=$HOME/.sp1/bin:$HOME/.cargo/bin:$PATH
command -v protoc >/dev/null || sudo apt-get install -y protobuf-compiler
command -v cargo >/dev/null || curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y
command -v cargo-prove >/dev/null || { curl -L https://sp1up.succinct.xyz | bash; "$HOME/.sp1/bin/sp1up" -v v6.10.0; }
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/zkeudr-zkvm-target}   # off /mnt/d: much faster builds
(cd zkvm && cargo build --release -p ccvm-script) || exit 1
BIN=$CARGO_TARGET_DIR/release/ccvm
A=$(basename "$AREA"); IN=build/zkvm/$A
for c in $CLASSES; do
  rm -rf "$IN/c$c"; go run ./cmd/zkvmexport -area "$AREA" -class "$c" -n "$NE" -out "$IN/c$c" || continue
  "$BIN" --inputs "$IN/c$c" --class "$c" --mode execute --n "$NE" --label D1 --out "$OUT"
done
for c in $CLASSES; do
  for f in $(ls "$IN/c$c"/*.json | head -n "$NP"); do   # one process per proof: clean peak memory
    d=$(mktemp -d); cp "$f" "$d/"
    /usr/bin/time -f "%M" -o "$d/rss" "$BIN" --inputs "$d" --class "$c" --mode compressed --n 1 --label D1 --out "$OUT"
    rc=$?
    if [ $rc -ne 0 ]; then
      echo "D1,$c,compressed,$(basename "$f" .json),,,,fail,$(( $(cat "$d/rss" 2>/dev/null || echo 0) / 1024 )),,,," >> "$OUT"
      echo "class $c $(basename "$f"): prove failed rc=$rc"
    fi
    rm -rf "$d"
  done
done
echo "zkVM rows in $OUT"
