# Settlement contract

Foundry project. `src/generated/EpochVerifier.sol` is written by
`go run ./cmd/epoch -mode setup -sol contracts/src/generated` and is not committed
(it depends on the wrap keys). `fixtures/epoch.json` is written by
`go run ./cmd/epoch -mode run -calldata contracts/fixtures`.

    forge install foundry-rs/forge-std --no-git
    forge test -vv
