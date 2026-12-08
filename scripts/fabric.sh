#!/usr/bin/env bash
# Deploy the ZK-EUDR chaincode on the Fabric test network (channel eudr).
# usage: scripts/fabric.sh TEST_NETWORK_DIR
set -euo pipefail
TN=${1:?path to fabric-samples/test-network}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# the chaincode module imports the main module through a replace directive:
# vendor it so the peer can build it without network access to the repo
rm -rf "$ROOT/build/cc" && mkdir -p "$ROOT/build/cc"
cp -r "$ROOT/chaincode"/*.go "$ROOT/chaincode/go.mod" "$ROOT/chaincode/go.sum" "$ROOT/chaincode/Dockerfile" "$ROOT/build/cc/"
mkdir -p "$ROOT/build/cc/zkeudr" && cp -r "$ROOT/go.mod" "$ROOT/go.sum" "$ROOT/circuits" "$ROOT/internal" "$ROOT/build/cc/zkeudr/"
sed -i 's#=> ../#=> ./zkeudr#' "$ROOT/build/cc/go.mod"
(cd "$ROOT/build/cc" && go mod vendor)
cd "$TN"
./network.sh down || true
# network.sh down leaves the chaincode-as-a-service containers running
docker rm -f peer0org1_zkeudr_ccaas peer0org2_zkeudr_ccaas >/dev/null 2>&1 || true
./network.sh up createChannel -c eudr -ca
# chaincode as a service: the peer's own docker build of Go chaincode fails on
# Docker 29 (fabric discussion 5386) and its ccenv image is older than Go 1.26
./network.sh deployCCAAS -c eudr -ccn zkeudr -ccp "$ROOT/build/cc" -ccv 1.0 -ccs 1
echo "chaincode zkeudr deployed on channel eudr"
