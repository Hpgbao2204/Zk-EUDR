#!/usr/bin/env bash
# Record the exact toolchain, dependency lock and key fingerprints of a run.
# Usage: scripts/fingerprint.sh [out.json]   (default results/fingerprints.json)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-results/fingerprints.json}
mkdir -p "$(dirname "$OUT")"
sha() { sha256sum "$1" | cut -d' ' -f1; }
{
  echo "{"
  echo "  \"date_utc\": \"$(date -u +%FT%TZ)\","
  echo "  \"git_commit\": \"$(git rev-parse HEAD 2>/dev/null || echo none)\","
  echo "  \"git_dirty\": $( [ -z "$(git status --porcelain 2>/dev/null)" ] && echo false || echo true ),"
  echo "  \"go\": \"$(go version | cut -d' ' -f3-)\","
  echo "  \"gnark\": \"$(go list -m -f '{{.Version}}' github.com/consensys/gnark)\","
  echo "  \"gnark_crypto\": \"$(go list -m -f '{{.Version}}' github.com/consensys/gnark-crypto)\","
  echo "  \"go_sum_sha256\": \"$(sha go.sum)\","
  echo "  \"forge\": \"$(forge --version 2>/dev/null | head -1 || echo none)\","
  echo "  \"docker\": \"$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo none)\","
  echo "  \"cpu\": \"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')\","
  echo "  \"mem_gb\": $(awk '/MemTotal/ {printf "%.1f", $2/1048576}' /proc/meminfo),"
  echo "  \"verifying_keys\": {"
  first=1
  for f in $(find keys -name '*.vk' 2>/dev/null | sort); do
    [ $first = 1 ] || echo ","
    first=0
    printf '    "%s": "%s"' "$f" "$(sha "$f")"
  done
  echo ""
  echo "  },"
  echo "  \"solidity_verifiers\": {"
  first=1
  for f in $(find contracts/src/generated -name '*.sol' 2>/dev/null | sort); do
    [ $first = 1 ] || echo ","
    first=0
    printf '    "%s": "%s"' "$f" "$(sha "$f")"
  done
  echo ""
  echo "  }"
  echo "}"
} > "$OUT"
echo "wrote $OUT"
