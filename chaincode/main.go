// Chaincode of ZK-EUDR on Hyperledger Fabric. It endorses the three kinds of
// registration only if they are valid against public data, so that every
// record the listeners append to the log can be processed by the batch
// relation: plot-verdict proofs verify natively, harvests and lots carry valid
// EdDSA signatures by registered keys, harvests stay within capacity and have
// fresh nullifiers, lots consume existing residual volume with mass balance.
// Every accepted registration is emitted as event "rec" with its JSON.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
	"github.com/Hpgbao2204/zk-eudr/internal/wire"
)

// Config is set by the administrator (map and registry authorities).
type Config struct {
	Admin    string   `json:"admin"` // MSP allowed to change the config
	Nu       string   `json:"nu"`
	Rmap     string   `json:"rmap"`
	Rreg     string   `json:"rreg"`
	ClassVKs []string `json:"class_vks"` // hex of Groth16 verifying keys (BLS12-377)
}

// Contract is the EUDR registration contract.
type Contract struct {
	contractapi.Contract
	vkCache map[string]groth16.VerifyingKey
}

var bp = batch.Default(8)

func (c *Contract) config(ctx contractapi.TransactionContextInterface) (*Config, error) {
	b, err := ctx.GetStub().GetState("cfg")
	if err != nil || b == nil {
		return nil, fmt.Errorf("not configured")
	}
	var cfg Config
	return &cfg, json.Unmarshal(b, &cfg)
}

// SetConfig stores the configuration; the first call fixes the admin MSP.
func (c *Contract) SetConfig(ctx contractapi.TransactionContextInterface, js string) error {
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return err
	}
	if old, err := c.config(ctx); err == nil && old.Admin != msp {
		return fmt.Errorf("only %s may change the config", old.Admin)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(js), &cfg); err != nil {
		return err
	}
	cfg.Admin = msp
	b, _ := json.Marshal(cfg)
	return ctx.GetStub().PutState("cfg", b)
}

func (c *Contract) vk(hexvk string) (groth16.VerifyingKey, error) {
	if c.vkCache == nil {
		c.vkCache = map[string]groth16.VerifyingKey{}
	}
	if v, ok := c.vkCache[hexvk]; ok {
		return v, nil
	}
	raw, err := wire.UnH(hexvk)
	if err != nil {
		return nil, err
	}
	v := groth16.NewVerifyingKey(ecc.BLS12_377)
	if _, err := v.ReadFrom(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	c.vkCache[hexvk] = v
	return v, nil
}

func emit(ctx contractapi.TransactionContextInterface, r *wire.Rec) error {
	b, _ := json.Marshal(r)
	return ctx.GetStub().SetEvent("rec", b)
}

func getInt(ctx contractapi.TransactionContextInterface, key string) (int64, bool, error) {
	b, err := ctx.GetStub().GetState(key)
	if err != nil || b == nil {
		return 0, false, err
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	return v, true, err
}

func putInt(ctx contractapi.TransactionContextInterface, key string, v int64) error {
	return ctx.GetStub().PutState(key, []byte(strconv.FormatInt(v, 10)))
}

func parse(js string) (*wire.Rec, *batch.Record, error) {
	var w wire.Rec
	if err := json.Unmarshal([]byte(js), &w); err != nil {
		return nil, nil, err
	}
	r, err := w.ToBatch()
	return &w, r, err
}

func checkSigner(cfg *Config, w *wire.Rec, r *batch.Record, nu fr.Element, regLeaf fr.Element) error {
	if r.Signer == nil || !r.Signer.Verify(r.Sig, bp.Hash(r, nu)) {
		return fmt.Errorf("bad signature")
	}
	root, err := wire.P(cfg.Rreg)
	if err != nil {
		return err
	}
	path := make([]fr.Element, len(w.RegPath))
	for i, s := range w.RegPath {
		if path[i], err = wire.P(s); err != nil {
			return err
		}
	}
	if !p2.Verify(root, regLeaf, w.RegIdx, path) {
		return fmt.Errorf("key not in registry")
	}
	return nil
}

// PlotVerdict registers (cm, nu, b, proof); the proof must verify for the
// current nu, map root and registry root.
func (c *Contract) PlotVerdict(ctx contractapi.TransactionContextInterface, js string) error {
	cfg, err := c.config(ctx)
	if err != nil {
		return err
	}
	w, r, err := parse(js)
	if err != nil || r.Kind != batch.KindPlot || (r.B != 0 && r.B != 1) {
		return fmt.Errorf("bad plot verdict: %v", err)
	}
	if w.Class < 0 || w.Class >= len(cfg.ClassVKs) {
		return fmt.Errorf("unknown class")
	}
	vk, err := c.vk(cfg.ClassVKs[w.Class])
	if err != nil {
		return err
	}
	raw, err := wire.UnH(w.Proof)
	if err != nil {
		return err
	}
	pr := groth16.NewProof(ecc.BLS12_377)
	if _, err := pr.ReadFrom(bytes.NewReader(raw)); err != nil {
		return err
	}
	pub, _ := witness.New(ecc.BLS12_377.ScalarField())
	ch := make(chan any, 5)
	for _, s := range []string{w.Cm, cfg.Nu, cfg.Rmap, cfg.Rreg} {
		e, err := wire.P(s)
		if err != nil {
			return err
		}
		var b big.Int
		ch <- e.BigInt(&b)
	}
	ch <- r.B
	close(ch)
	if err := pub.Fill(5, 0, ch); err != nil {
		return err
	}
	if err := groth16.Verify(pr, vk, pub, stdgroth16.GetNativeVerifierOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField())); err != nil {
		return fmt.Errorf("proof rejected: %w", err)
	}
	return emit(ctx, w)
}

// Harvest registers (cm, w, season, nonce) signed by the plot's key.
func (c *Contract) Harvest(ctx contractapi.TransactionContextInterface, js string) error {
	cfg, err := c.config(ctx)
	if err != nil {
		return err
	}
	w, r, err := parse(js)
	if err != nil || r.Kind != batch.KindHarvest || r.W <= 0 || r.W >= 1<<59 || r.Cap >= 1<<60 || r.Season < 0 {
		return fmt.Errorf("bad harvest: %v", err)
	}
	nu, _ := wire.P(cfg.Nu)
	if err := checkSigner(cfg, w, r, nu, p2.Hash(r.Cm, r.Signer.PKH(), p2.E(r.Cap))); err != nil {
		return err
	}
	uk := "u~" + w.Cm + "~" + strconv.FormatInt(r.Season, 10)
	u, _, err := getInt(ctx, uk)
	if err != nil {
		return err
	}
	if u+r.W > r.Cap {
		return fmt.Errorf("capacity exceeded")
	}
	nfk := "nf~" + wire.F(bp.Nf(r))
	if _, ok, _ := getInt(ctx, nfk); ok {
		return fmt.Errorf("nullifier exists")
	}
	if err := putInt(ctx, uk, u+r.W); err != nil {
		return err
	}
	if err := putInt(ctx, nfk, r.W); err != nil {
		return err
	}
	return emit(ctx, w)
}

// Lot closes a lot under a DDS reference, consuming residual harvest volume.
func (c *Contract) Lot(ctx contractapi.TransactionContextInterface, js string) error {
	cfg, err := c.config(ctx)
	if err != nil {
		return err
	}
	w, r, err := parse(js)
	if err != nil || r.Kind != batch.KindLot || len(r.In) == 0 || len(r.In) > bp.M || len(r.Ts) > bp.K || r.QLot < 0 {
		return fmt.Errorf("bad lot: %v", err)
	}
	for _, ts := range r.Ts {
		if ts < 0 || ts >= 1<<40 {
			return fmt.Errorf("bad timestamp")
		}
	}
	nu, _ := wire.P(cfg.Nu)
	if err := checkSigner(cfg, w, r, nu, p2.Hash(p2.E(0), r.Signer.PKH(), p2.E(0))); err != nil {
		return err
	}
	var sum int64
	om := map[string]int64{}
	for _, in := range r.In {
		if in.Gamma < 0 || in.Gamma >= len(bp.Gamma) || in.Q < 0 || in.Q >= 1<<59 {
			return fmt.Errorf("bad input")
		}
		k := "nf~" + wire.F(in.Nf)
		v, ok := om[k]
		if !ok {
			if v, ok, err = getInt(ctx, k); err != nil || !ok {
				return fmt.Errorf("unknown harvest")
			}
		}
		if v < in.Q {
			return fmt.Errorf("over-consumption")
		}
		om[k] = v - in.Q
		sum += bp.Gamma[in.Gamma] * in.Q
	}
	if sum != 1000*r.QLot {
		return fmt.Errorf("mass balance")
	}
	for k, v := range om {
		if err := putInt(ctx, k, v); err != nil {
			return err
		}
	}
	return emit(ctx, w)
}

func main() {
	cc, err := contractapi.NewChaincode(&Contract{})
	if err != nil {
		panic(err)
	}
	// chaincode as a service (test-network deployCCAAS): the peer dials this
	// server instead of building the chaincode image itself
	if addr := os.Getenv("CHAINCODE_SERVER_ADDRESS"); addr != "" {
		srv := &shim.ChaincodeServer{
			CCID:     os.Getenv("CHAINCODE_ID"),
			Address:  addr,
			CC:       cc,
			TLSProps: shim.TLSProperties{Disabled: true},
		}
		if err := srv.Start(); err != nil {
			panic(err)
		}
		return
	}
	if err := cc.Start(); err != nil {
		panic(err)
	}
}
