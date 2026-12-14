#!/usr/bin/env bash
# RQ2 on a physical Raspberry Pi 5 (gateway class D2, measured natively).
# Runs on the laptop (WSL). Copies an arm64 prover, the CellCover keys of
# classes 0-4 and the ES witnesses to the Pi, and fetches the results back.
#
# usage: scripts/pi5.sh push [HOST]     # build + copy (~8.7 GB)
#        scripts/pi5.sh pull [HOST]     # results -> results/rq2_pi5*.csv
#        HOST defaults to hpgbao@pi5.local
set -euo pipefail
CMD=${1:?push or pull}
HOST=${2:-hpgbao@pi5.local}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
R=zkeudr   # directory on the Pi, under the user's home
CLASSES="v16-h24-k4-c4-p64-w24 v32-h48-k4-c4-p128-w48 v64-h96-k8-c8-p256-w96 v128-h192-k8-c8-p512-w192 v256-h384-k16-c16-p1024-w384"

case "$CMD" in
push)
  mkdir -p "$ROOT/bin"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/provebench-arm64 ./cmd/provebench)
  ssh "$HOST" "mkdir -p $R/bin $R/keys $R/results"
  scp "$ROOT/bin/provebench-arm64" "$HOST:$R/bin/provebench"
  scp "$ROOT/scripts/pi5_run.sh" "$HOST:$R/pi5_run.sh"
  ssh "$HOST" "chmod +x $R/bin/provebench $R/pi5_run.sh"
  # keys + witnesses; PLONK keys of class 4 are not copied (19 GB peak, cannot fit 8 GB)
  for c in $CLASSES; do
    files="$c/groth16.ccs $c/groth16.pk $c/groth16.vk $c/wit-es"
    [ "$c" = v256-h384-k16-c16-p1024-w384 ] || files="$files $c/plonk.ccs $c/plonk.pk $c/plonk.vk"
    echo "copying $c"
    tar -C "$ROOT/keys" -cf - $files | ssh "$HOST" "tar -C $R/keys -xf -"
  done
  ssh "$HOST" "du -sh $R; df -h ~ | tail -1"
  echo "done. On the Pi: sudo swapoff -a; cd ~/$R && nohup ./pi5_run.sh > run.log 2>&1 &"
  ;;
pull)
  mkdir -p "$ROOT/results/pi5"
  scp "$HOST:$R/results/*" "$ROOT/results/pi5/"
  scp "$HOST:$R/run.log" "$ROOT/results/pi5/" || true
  ls -la "$ROOT/results/pi5"
  ;;
*) echo "push or pull"; exit 2 ;;
esac
