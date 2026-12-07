package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/cid"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
	"github.com/Hpgbao2204/zk-eudr/internal/wire"
)

type stub struct {
	shim.ChaincodeStubInterface
	kv     map[string][]byte
	events []string
}

func (s *stub) GetState(k string) ([]byte, error) { return s.kv[k], nil }
func (s *stub) PutState(k string, v []byte) error { s.kv[k] = v; return nil }
func (s *stub) SetEvent(n string, p []byte) error { s.events = append(s.events, string(p)); return nil }

type ident struct{ cid.ClientIdentity }

func (ident) GetMSPID() (string, error) { return "Org1MSP", nil }

func ctx() (*contractapi.TransactionContext, *stub) {
	s := &stub{kv: map[string][]byte{}}
	c := &contractapi.TransactionContext{}
	c.SetStub(s)
	c.SetClientIdentity(ident{})
	return c, s
}

func TestChaincode(t *testing.T) {
	// a small CellCover class
	cp := cellcover.Params{D: 16, T: 16, NTX: 4, Vmax: 4, Hmax: 8, Kmax: 2, Cmax: 2, Pmax: 24, Rho: 8, DepthMap: 8, DepthReg: 4, CoordBits: 32}
	cs, err := frontend.Compile(ecc.BLS12_377.ScalarField(), r1cs.NewBuilder[constraint.U64], cellcover.New(cp))
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, _ := groth16.Setup(cs)
	m := mapc.New(cp.T, cp.NTX, 4, 1)
	mt := m.Commit()
	coop, trader := batch.NewKey(), batch.NewKey()
	poly := geom.Poly{{X: 40, Y: 40}, {X: 100, Y: 40}, {X: 100, Y: 100}}
	pl := cellcover.Plot{Poly: poly, Salt: p2.E(3), Pk: coop.PKH(), Cap: 100, RegIdx: 0}
	cm := cellcover.Commit(cp, poly, pl.Salt)
	leaves := []fr.Element{cellcover.RegLeaf(cm, coop.PKH(), 100), p2.Hash(p2.E(0), trader.PKH(), p2.E(0))}
	reg := p2.NewTree(leaves, cp.DepthReg)
	pol := geom.Policy{Kappa: 0, KappaL: -1}
	res, err := cellcover.Assign(cp, pl, reg, m, mt, pol)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := frontend.NewWitness(res.Assignment, ecc.BLS12_377.ScalarField())
	pr, err := groth16.Prove(cs, pk, w, stdgroth16.GetNativeProverOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField()))
	if err != nil {
		t.Fatal(err)
	}
	var vb, pb bytes.Buffer
	vk.WriteTo(&vb)
	pr.WriteTo(&pb)
	nu := cellcover.Nu(m.Ver, pol)
	cfg, _ := json.Marshal(Config{Nu: wire.F(nu), Rmap: wire.F(mt.Root()), Rreg: wire.F(reg.Root()), ClassVKs: []string{wire.H(vb.Bytes())}})
	cc := &Contract{}
	c, s := ctx()
	if err := cc.SetConfig(c, string(cfg)); err != nil {
		t.Fatal(err)
	}
	js := func(r wire.Rec) string { b, _ := json.Marshal(r); return string(b) }
	path := func(i int) []string {
		var r []string
		for _, e := range reg.Path(i) {
			r = append(r, wire.F(e))
		}
		return r
	}
	// plot verdict
	b := map[bool]int64{true: 1, false: 0}[res.Pass]
	pv := wire.Rec{Kind: batch.KindPlot, Cm: wire.F(cm), B: b, Proof: wire.H(pb.Bytes())}
	if err := cc.PlotVerdict(c, js(pv)); err != nil {
		t.Fatalf("honest plot verdict: %v", err)
	}
	pv.B = 1 - b
	if cc.PlotVerdict(c, js(pv)) == nil {
		t.Fatal("flipped verdict endorsed")
	}
	// harvest
	h := &batch.Record{Kind: batch.KindHarvest, Cm: cm, W: 60, Season: 1, Cap: 100, Nonce: p2.E(9), Signer: coop, RegIdx: 0}
	h.Sig = coop.Sign(bp.Hash(h, nu))
	hw := wire.FromBatch(h)
	hw.RegPath = path(0)
	if err := cc.Harvest(c, js(hw)); err != nil {
		t.Fatalf("harvest: %v", err)
	}
	if cc.Harvest(c, js(hw)) == nil {
		t.Fatal("replayed harvest endorsed")
	}
	h2 := &batch.Record{Kind: batch.KindHarvest, Cm: cm, W: 50, Season: 1, Cap: 100, Nonce: p2.E(10), Signer: coop, RegIdx: 0}
	h2.Sig = coop.Sign(bp.Hash(h2, nu))
	h2w := wire.FromBatch(h2)
	h2w.RegPath = path(0)
	if cc.Harvest(c, js(h2w)) == nil {
		t.Fatal("capacity overrun endorsed")
	}
	// lot
	nf := bp.Nf(h)
	lot := func(q, qlot int64) wire.Rec {
		l := &batch.Record{Kind: batch.KindLot, Dds: p2.E(5), In: []batch.Input{{Nf: nf, Q: q, Gamma: 0}}, QLot: qlot, Ts: []int64{1}, Signer: trader, RegIdx: 1}
		l.Sig = trader.Sign(bp.Hash(l, nu))
		lw := wire.FromBatch(l)
		lw.RegPath = path(1)
		return lw
	}
	if cc.Lot(c, js(lot(40, 41))) == nil {
		t.Fatal("mass imbalance endorsed")
	}
	if err := cc.Lot(c, js(lot(40, 40))); err != nil {
		t.Fatalf("lot: %v", err)
	}
	if cc.Lot(c, js(lot(30, 30))) == nil {
		t.Fatal("over-consumption endorsed")
	}
	if len(s.events) != 3 {
		t.Fatalf("%d events", len(s.events))
	}
}
