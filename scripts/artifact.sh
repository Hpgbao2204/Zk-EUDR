#!/usr/bin/env bash
# Build the anonymised review artifact in build/artifact: source at HEAD,
# toolchain and key fingerprints, aggregate results only, and the synthetic
# study area as a fixture. CAR polygons and per-plot results of the CAR areas
# never enter the artifact; the data scripts download and prepare them instead.
# Usage: scripts/artifact.sh   then zip build/artifact and upload it to an
# anonymous host (for example anonymous.4open.science).
set -euo pipefail
cd "$(dirname "$0")/.."
A=build/artifact
rm -rf "$A" && mkdir -p "$A/results" "$A/fixtures"
git archive --format=tar HEAD | tar -x -C "$A"
scripts/fingerprint.sh "$A/results/fingerprints.json"
# aggregate results (no per-plot rows of CAR areas)
for f in summary.json charts2.json rq1_check.jsonl rq1_gdal.jsonl rq1_extra.json percell.json ablation_size.json \
         rq1_synth.csv rq3_attacks.csv rq4_epochs.csv rq4_epochs_r5.csv rq4_latency_r5.csv rq4_parallel.csv rq4_setup.csv \
         rq4_forge.txt setup.csv rq4live_agg.json rq2_es.csv rq2_es_gml.csv rq2_repeat.csv baselines_forge.txt replay_forge.txt; do
  [ -f "results/$f" ] && cp "results/$f" "$A/results/"
done
for f in results/rq4live_*.csv results/rq4par/*.csv; do [ -f "$f" ] && cp "$f" "$A/results/"; done
# synthetic area: public forest map crop and synthetic plots
if [ -d ../data/areas/synth ]; then
  mkdir -p "$A/fixtures/synth" && cp ../data/areas/synth/* "$A/fixtures/synth/"
fi
# calldata of the real-proof tests
for f in contracts/fixtures/*.json; do [ -f "$f" ] && cp "$f" "$A/fixtures/"; done
# strip author identity from the copy
grep -rIl -e 'Hpgbao2204' "$A" | xargs -r sed -i 's/Hpgbao2204/anonymous/g'
echo "artifact in $A ($(du -sh "$A" | cut -f1)); check it, then zip and upload"
