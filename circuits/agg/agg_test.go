package agg

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

func setup(t *testing.T, c frontend.Circuit) (constraint.ConstraintSystem, groth16.ProvingKey, groth16.VerifyingKey) {
	cs, err := frontend.Compile(ecc.BLS12_377.ScalarField(), r1cs.NewBuilder[constraint.U64], c)
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}
	return cs, pk, vk
}

func prove(t *testing.T, cs constraint.ConstraintSystem, pk groth16.ProvingKey, a frontend.Circuit) Proof {
	w, err := frontend.NewWitness(a, ecc.BLS12_377.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pr, err := groth16.Prove(cs, pk, w, stdgroth16.GetNativeProverOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField()))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := w.Public()
	return Proof{pr, pub}
}

func bi(e blsfr.Element) *big.Int { var b big.Int; e.BigInt(&b); return &b }

func TestEpoch(t *testing.T) {
	if testing.Short() {
		t.Skip("proves inner circuits")
	}
	// CellCover world
	cp := cellcover.Params{D: 16, T: 16, NTX: 4, Vmax: 4, Hmax: 8, Kmax: 2, Cmax: 2, Pmax: 24, Rho: 8, DepthMap: 8, DepthReg: 4, CoordBits: 32}
	m := mapc.New(cp.T, cp.NTX, 4, 3)
	m.SetF(5, 5, true)
	mt := m.Commit()
	coop, trader := batch.NewKey(), batch.NewKey()
	polys := []geom.Poly{{{40, 40}, {100, 40}, {100, 100}, {40, 100}}, {{100, 100}, {140, 100}, {120, 140}}}
	plots := make([]cellcover.Plot, 2)
	leaves := make([]blsfr.Element, 1<<cp.DepthReg)
	cms := make([]blsfr.Element, 2)
	for i, poly := range polys {
		plots[i] = cellcover.Plot{Poly: poly, Salt: p2.E(int64(i + 5)), Pk: coop.PKH(), Cap: 500, RegIdx: i}
		cms[i] = cellcover.Commit(cp, poly, plots[i].Salt)
		leaves[i] = cellcover.RegLeaf(cms[i], coop.PKH(), 500)
	}
	leaves[2] = p2.Hash(p2.E(0), trader.PKH(), p2.E(0))
	reg := p2.NewTree(leaves, cp.DepthReg)
	pol := geom.Policy{Kappa: 0, KappaL: -1}
	ccCS, ccPK, ccVK := setup(t, cellcover.New(cp))
	var ccProofs []Proof
	var bs []int64
	for i := range plots {
		res, err := cellcover.Assign(cp, plots[i], reg, m, mt, pol)
		if err != nil {
			t.Fatal(err)
		}
		bs = append(bs, map[bool]int64{true: 1, false: 0}[res.Pass])
		ccProofs = append(ccProofs, prove(t, ccCS, ccPK, res.Assignment))
	}
	if bs[0] != 0 || bs[1] != 1 {
		t.Fatalf("verdicts %v", bs)
	}
	// batches
	bp := batch.Default(2)
	bp.DS, bp.DL, bp.DV, bp.DR = 16, 8, 8, cp.DepthReg
	st := batch.NewState(bp, cellcover.Nu(m.Ver, pol), mt.Root(), reg)
	h := &batch.Record{Kind: batch.KindHarvest, Cm: cms[1], W: 10, Season: 1, Cap: 500, Signer: coop, RegIdx: 1}
	h.Sig = coop.Sign(bp.Hash(h, st.Nu))
	bCS, bPK, bVK := setup(t, batch.New(bp))
	s0 := st.Snap()
	c1, _, _, err := st.Batch([]*batch.Record{{Kind: batch.KindPlot, Cm: cms[0], B: bs[0]}, {Kind: batch.KindPlot, Cm: cms[1], B: bs[1]}})
	if err != nil {
		t.Fatal(err)
	}
	c2, _, s2, err := st.Batch([]*batch.Record{h})
	if err != nil {
		t.Fatal(err)
	}
	b1, b2 := prove(t, bCS, bPK, c1), prove(t, bCS, bPK, c2)
	// aggregator
	p := Params{L: 3, Q: 3, B: bp.B}
	fvk, _ := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](bVK)
	cvk, _ := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](ccVK)
	circ := New(p, fvk, []VK{cvk}, bCS, ccCS)
	var x [NStmt]*big.Int
	x[iN0], x[iN1] = big.NewInt(int64(s0.N)), big.NewInt(int64(s2.N))
	x[iVN0], x[iVN1] = big.NewInt(int64(s0.VN)), big.NewInt(int64(s2.VN))
	x[iAcc0], x[iAcc1], x[iV0], x[iV1], x[iSt0], x[iSt1] = bi(s0.Acc), bi(s2.Acc), bi(s0.V), bi(s2.V), bi(s0.St), bi(s2.St)
	x[iCnt0], x[iCnt1], x[iFl0], x[iFl1] = big.NewInt(s0.Cnt), big.NewInt(s2.Cnt), big.NewInt(s0.Fl), big.NewInt(s2.Fl)
	x[iNu], x[iRmap], x[iRreg] = bi(st.Nu), bi(mt.Root()), bi(reg.Root())
	cc := []CC{{ccProofs[0], 0, 0}, {ccProofs[1], 0, 1}}
	a, err := Assign(p, x, []Proof{b1, b2}, cc, b1, cc[0])
	if err != nil {
		t.Fatal(err)
	}
	for i, pr := range []Proof{b1, b2, ccProofs[0], ccProofs[1]} {
		vk := bVK
		if i >= 2 {
			vk = ccVK
		}
		if err := groth16.Verify(pr.Proof, vk, pr.Public, stdgroth16.GetNativeVerifierOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField())); err != nil {
			t.Fatalf("native verify %d: %v", i, err)
		}
		cs := bCS
		if i >= 2 {
			cs = ccCS
		}
		pp, _ := stdgroth16.ValueOfProof[g1, g2](pr.Proof)
		ww, _ := stdgroth16.ValueOfWitness[fr_](pr.Public)
		fv, _ := stdgroth16.ValueOfVerifyingKeyFixed[g1, g2, gt](vk)
		if err := test.IsSolved(&rtOuter{P: stdgroth16.PlaceholderProof[g1, g2](cs), W: stdgroth16.PlaceholderWitness[fr_](cs), VK: fv, Fixed: true, VKW: stdgroth16.PlaceholderVerifyingKey[g1, g2, gt](cs)},
			&rtOuter{P: pp, W: ww, VKW: func() VK { v, _ := stdgroth16.ValueOfVerifyingKey[g1, g2, gt](vk); return v }()}, ecc.BW6_761.ScalarField()); err != nil {
			t.Fatalf("recursive verify %d: %v", i, err)
		}
	}
	if err := test.IsSolved(circ, a, ecc.BW6_761.ScalarField()); err != nil {
		t.Fatalf("honest epoch rejected: %v", err)
	}
	// a plot verdict without its CellCover proof is rejected
	a2, _ := Assign(p, x, []Proof{b1, b2}, cc[:1], b1, cc[0])
	if test.IsSolved(circ, a2, ecc.BW6_761.ScalarField()) == nil {
		t.Fatal("uncovered plot slot accepted")
	}
	// a CellCover proof for another slot (verdict mismatch) is rejected
	a3, _ := Assign(p, x, []Proof{b1, b2}, []CC{{ccProofs[0], 0, 1}, {ccProofs[1], 0, 0}}, b1, cc[0])
	if test.IsSolved(circ, a3, ecc.BW6_761.ScalarField()) == nil {
		t.Fatal("swapped CellCover proofs accepted")
	}
	// dropping the second batch (statement still claims its end) is rejected
	a4, _ := Assign(p, x, []Proof{b1}, cc, b1, cc[0])
	if test.IsSolved(circ, a4, ecc.BW6_761.ScalarField()) == nil {
		t.Fatal("dropped batch accepted")
	}
}
