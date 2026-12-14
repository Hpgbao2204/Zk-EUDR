#!/usr/bin/env bash
# Runs ON the Raspberry Pi 5, from ~/zkeudr (see scripts/pi5.sh).
# Order (most important first, resumable: finished steps are skipped):
#   1. Groth16 classes 0-4, 20 ES plots each, repetition 1
#   2. PLONK classes 0-3, 20 plots each (class 4 PLONK needs ~19 GB)
#   3. Groth16 classes 0-4, repetitions 2 and 3
# Same setting as the D2 container: 4 cores, GOMEMLIMIT = 90% of 8 GB, no swap
# (an OOM kill is a result, written as a row). A monitor logs temperature,
# throttling, clock and free memory every 5 s.
set -uo pipefail
cd "$(dirname "$0")"
OUT=results/rq2_pi5.csv
MON=results/pi5_monitor.csv
DONE=results/.done
mkdir -p results; touch "$DONE"
CL=(v16-h24-k4-c4-p64-w24 v32-h48-k4-c4-p128-w48 v64-h96-k8-c8-p256-w96 v128-h192-k8-c8-p512-w192 v256-h384-k16-c16-p1024-w384)

if [ "$(swapon --noheadings | wc -l)" != 0 ] && [ "${ALLOW_SWAP:-0}" != 1 ]; then
  echo "swap is on: run 'sudo swapoff -a' first (or ALLOW_SWAP=1 to measure with zram)"; exit 1
fi

{ echo "== $(date -u +%FT%TZ)"; cat /proc/device-tree/model; echo; uname -a; grep PRETTY /etc/os-release
  lscpu | grep -E 'Model name|^CPU\(s\)|max MHz'; free -m; swapon --show
  cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
  vcgencmd measure_temp; vcgencmd get_throttled; ./bin/provebench -h 2>&1 | head -1; } > results/pi5_system.txt 2>&1

( echo "t,temp_c,throttled,arm_hz,mem_avail_mb"
  while true; do
    echo "$(date -u +%FT%TZ),$(vcgencmd measure_temp | tr -dc '0-9.'),$(vcgencmd get_throttled | cut -d= -f2),$(vcgencmd measure_clock arm | cut -d= -f2),$(( $(grep MemAvailable /proc/meminfo | tr -dc 0-9) / 1024 ))"
    sleep 5
  done ) >> "$MON" &
MONPID=$!
trap 'kill $MONPID 2>/dev/null' EXIT

export GOMEMLIMIT=7372MiB   # 90% of 8 GB, as in the D2 container
run() { # label class-index backend
  local key="$1 $2 $3"
  grep -qxF "$key" "$DONE" && { echo "skip $key"; return; }
  echo "=== $(date -u +%FT%TZ) $key"
  rc=0
  ./bin/provebench -mode prove -class "$2" -backend "$3" -keys keys -area es -label "$1" -out "$OUT" || rc=$?
  if [ "$rc" = 137 ]; then echo "$1,oom,${CL[$2]},$3,,,,,4," >> "$OUT"
  elif [ "$rc" != 0 ]; then echo "$1,fail$rc,${CL[$2]},$3,,,,,4," >> "$OUT"; fi
  echo "$key" >> "$DONE"
}

for c in 0 1 2 3 4; do run P5r1 $c groth16; done
for c in 0 1 2 3;   do run P5r1 $c plonk; done
for r in 2 3; do for c in 0 1 2 3 4; do run P5r$r $c groth16; done; done
echo "=== all done $(date -u +%FT%TZ)"
vcgencmd get_throttled >> results/pi5_system.txt
