#!/usr/bin/env bash
# EPCIS 2.0 / TRACES DDS mapping on the synthetic area, validated against the official schemas:
#   GS1 EPCIS 2.0 JSON schema (github.com/gs1/EPCIS) and the TRACES EUDRDueDiligenceStatementServiceV4 XSD
#   (copy of the EC acceptance-endpoint XSD in github.com/mfrntic/eudr-api-client, docs/eudr_docs 8.2.2/V4).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
AREA=${1:-$ROOT/../data/areas/synth}; OUT=build/epcis; S=build/schemas
rm -rf "$OUT"; mkdir -p "$S"
go run ./cmd/epcisexport -area "$AREA" -n 400 -out "$OUT"
[ -f "$S/EPCIS-JSON-Schema.json" ] || curl -sSfL -o "$S/EPCIS-JSON-Schema.json" https://raw.githubusercontent.com/gs1/EPCIS/6f71468231838e424bb5dfa836e006e8dc69615c/EPCIS-JSON-Schema.json
X="https://raw.githubusercontent.com/mfrntic/eudr-api-client/f9b19d63d80578eb13d66349f6ec2719078fa51f/docs/eudr_docs%208.2.2"
for f in xsd1-base-v4 xsd3-eudr-common-v4 xsd4-due-diligence-statement-v4 xsd5-error-v01; do
  [ -f "$S/$f.xsd" ] || curl -sSfL -o "$S/$f.xsd" "$X/V4/EUDRDueDiligenceStatementServiceV4/$f.xsd"; done
for f in uncefact-iso2-alpha-language-code uncefact-unqualified-data-type-21; do
  [ -f "$S/$f.xsd" ] || curl -sSfL -o "$S/$f.xsd" "$X/shared/$f.xsd"; done
sed -i -E 's#schemaLocation="https://[^"]*\?xsd=3"#schemaLocation="xsd3-eudr-common-v4.xsd"#; s#schemaLocation="https://[^"]*\?xsd=5"#schemaLocation="xsd5-error-v01.xsd"#; s#schemaLocation="https://[^"]*\?xsd=6"#schemaLocation="uncefact-iso2-alpha-language-code.xsd"#; s#schemaLocation="https://[^"]*\?xsd=7"#schemaLocation="uncefact-unqualified-data-type-21.xsd"#' "$S"/*.xsd
command -v xmllint >/dev/null || sudo apt-get install -y libxml2-utils
"${PY:-$ROOT/env/py/bin/python}" -m pip -q install jsonschema 2>/dev/null || true
"${PY:-$ROOT/env/py/bin/python}" scripts/epcis_validate.py "$OUT" "$S/EPCIS-JSON-Schema.json" "$S/xsd4-due-diligence-statement-v4.xsd" results/epcis.json
