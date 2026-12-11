# ZK-EUDR

Zero-knowledge deforestation-free attestation for EUDR supply chains on commodity devices: cooperative gateways prove that a plot polygon avoids the forest cells of a committed map (CellCover), a Hyperledger Fabric consortium registers plot verdicts, harvests and lots, and an operator proves each checkpointed epoch of the registration log (ledger-complete epoch attestation) and settles it on an EVM contract.

This repository holds the code only. Plot polygons from the Brazilian CAR registry are personal data of landholders: they are never committed here, and every published result derived from them is an aggregate statistic.

## Layout

| Path | Content |
|---|---|
| `internal/geom` | Exact reference implementation of CellCover (boundary cells, inner-centre cells, runs, verdict), checked against a brute-force oracle |
| `internal/p2`, `internal/smt`, `internal/imt` | Poseidon2 over the BLS12-377 scalar field, sparse Merkle tree (depth 64) and append-only Merkle tree (depth 32), matching the circuits |
| `internal/mapc` | Commitment of the forest and loss layers as a Merkle tree over tile row words |
| `internal/dataset`, `internal/bench`, `internal/keys`, `internal/wire` | Area loading, measurement helpers, key storage, serialisation |
| `circuits/cellcover` | Gateway relation R_cc (Groth16 and PLONK over BLS12-377), size classes 0 to 4 |
| `circuits/batch` | Batch leaf over BLS12-377: log append, state transitions C1 to C5, verdict tree |
| `circuits/agg` | Aggregator over BW6-761: verifies L batch leaves and Q CellCover proofs, outputs SHA-256 of the 17-word statement |
| `circuits/percell` | Exact per-cell baseline (every cell of the window against every edge), for the size comparison of RQ1 |
| `circuits/wrap` | BN254 Groth16 wrap with one public input, verified on chain |
| `chaincode` | Fabric chaincode (deployed as a service), public checks at endorsement |
| `fabapp/cmd/listener`, `fabapp/cmd/client` | Block listener that builds the registration log and signs checkpoints; load generator |
| `contracts` | `EpochSettlement.sol` and Foundry tests (quorum, contiguity, stale roots, real proof) |
| `cmd/*` | Experiment drivers: `rq1`, `rq1check` (cross-tile plots, oracle on real plots), `percellsize`, `rq3`, `provebench` (RQ2), `epoch` (RQ4), size and synthetic-data tools |
| `docker/Dockerfile.device`, `scripts/psi.py` | Emulated devices D2 to D4 (cgroup cores and memory) and the per-core speed factor psi |
| `scripts/` | Runbook (`run_all.sh`), Fabric setup, RQ2 and RQ4 runners, aggregation of results (`agg_charts.py`) |

## Requirements

Go 1.26 or newer, Docker, Foundry, Python 3 with geopandas and rasterio (stage `pyenv`), and the Fabric 2.5 test network for RQ4. The experiments were run in WSL2 on a Ryzen 7 7840HS laptop with 27 GB for WSL.

```
go test -short ./...
(cd contracts && forge test)
```

## Data

The data are not redistributed. Download them into `../data` as listed in `../data/SOURCES.md`: JRC GFC2020 V4 forest map tiles, Hansen Global Forest Change v1.12 loss year, and CAR plot polygons of Rondônia, Tocantins and Espírito Santo from the public SICAR portal.

## Reproducing the evaluation

Run one stage at a time; logs go to `results/logs/` and CSV files to `results/`.

```
scripts/run_all.sh check      # toolchain
scripts/run_all.sh pyenv      # Python environment
scripts/run_all.sh test       # unit tests
scripts/run_all.sh areas      # crop study areas (44 x 44 tiles of 256 cells)
scripts/run_all.sh rq1        # RQ1: CellCover against vertex, centroid and bounding-box tests
scripts/run_all.sh rq3        # RQ3: attacks against the full system and four ablations
scripts/run_all.sh rq2keys    # RQ2: key generation per size class (about 6 hours, up to 12 GB)
scripts/run_all.sh rq2d1      # RQ2: proving on D1
scripts/run_all.sh rq2docker  # RQ2: proving on emulated D2 to D4
scripts/run_all.sh epoch      # RQ4: epoch circuit setup
scripts/run_all.sh rq4        # RQ4: Fabric, listener, load, epoch proving, settlement
scripts/rq4par.sh 8           # RQ4: operator throughput with parallel epochs
scripts/run_all.sh review     # cross-tile and map-update tests, oracle and GDAL checks, per-cell baseline, confusion counts
scripts/run_all.sh rq4live    # RQ4: operator proves epochs during the load, at 0.2, 0.3 and 0.6 records/s
scripts/run_all.sh rq2repeat  # RQ2: three repetitions of Groth16 on D1 and D2, classes 0-4
scripts/run_all.sh replay     # two real epochs across a map update + Foundry replay and settlement baselines
scripts/run_all.sh ablsize    # constraint cost of each mechanism and of a depth-128 state tree
scripts/run_all.sh artifact   # anonymised review artifact (aggregate results, fingerprints, synthetic fixture)
python3 scripts/agg_charts.py # aggregate statistics used in the paper
```

Two tests replay the cases that matter most for soundness: `TestCrossTile` proves plots whose edge ranges and inner intervals cross a tile border (they are covered by consecutive runs in two tiles), and `TestHarvestLotAcrossMapUpdate` registers a harvest, updates the map, and closes a lot from it in the next epoch; the harvest verdict is stored with the residual volume (`H(3, nf) -> 2*omega + b`), so the lot inherits the verdict assigned at harvest time, and a plot certified after its harvest does not clear it. `epoch -mode replay` repeats this scenario with real proofs for two epochs, and `ReplayTest` settles both on the contract across `setMap`.

The state tree depth is 64 by default; `ZKEUDR_STATE_DEPTH=128` selects the depth recommended above about a million state keys (set up new keys in a separate key directory). `State.SaltKeys` derives verdict-leaf salts as `H(4, k, n)` from a cooperative key, so the cooperative can open its own verdicts without the operator.

## License

See `LICENSE`.
