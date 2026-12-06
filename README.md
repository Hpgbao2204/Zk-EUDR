# ZK-EUDR

Zero-knowledge deforestation-free attestation for EUDR supply chains on commodity devices.

This repository holds the code only. Plot polygons from the Brazilian CAR registry are personal data of
landholders: they are never committed here, and every result derived from them is an aggregate statistic.

## Layout

| Path | Content |
|---|---|
| `internal/geom` | exact reference of CellCover (Sup, Inn, runs, verdict), checked against a brute-force oracle |
| `internal/p2` | Poseidon2 hash and Merkle trees over the BLS12-377 scalar field, matching the circuits |
| `internal/mapc` | commitment of the forest map as a Merkle tree over tile row words |
| `circuits/cellcover` | the gateway relation R_cc in gnark (Groth16 and PLONK) and its witness builder |

More components (batch, aggregation and wrap circuits, Fabric chaincode and block listener, settlement
contract, device emulation and benchmark harness) are added as the evaluation proceeds.

## Requirements

Go 1.26 or newer (the toolchain is fetched automatically by `go`).

```
go test -short ./...
```
