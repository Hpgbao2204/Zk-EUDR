// Package agg is the epoch aggregator over BW6-761: it verifies L batch-leaf
// proofs and Q CellCover proofs (all Groth16 over BLS12-377) natively, checks
// that the batches chain and that every plot-verdict slot of every batch is
// covered by exactly one valid CellCover proof with the same public values,
// and exposes only the SHA-256 digest of the epoch statement x_e.
package agg

import (
	"math/big"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/math/emulated"

	"github.com/Hpgbao2204/zk-eudr/circuits/gad"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

type (
	fr  = sw_bls12377.ScalarField
	fr_ = sw_bls12377.ScalarField
	g1  = sw_bls12377.G1Affine
	g2  = sw_bls12377.G2Affine
	gt  = sw_bls12377.GT
	VK  = stdgroth16.VerifyingKey[g1, g2, gt]
	Prf = stdgroth16.Proof[g1, g2]
	Wit = stdgroth16.Witness[fr]
)

// Statement field order (also the order hashed into HX).
const (
	iN0 = iota
	iN1
	iAcc0
	iAcc1
	iVN0
	iVN1
	iV0
	iV1
	iSt0
	iSt1
	iCnt0
	iCnt1
	iFl0
	iFl1
	iNu
	iRmap
	iRreg
	NStmt
)

// Params of an aggregator.
type Params struct {
	L, Q, B int // batch proofs, CellCover proof slots, records per batch
}

// Circuit is the aggregator.
type Circuit struct {
	P        Params `gnark:"-"`
	BatchVK  VK     `gnark:"-"`
	ClassVKs []VK   `gnark:"-"`

	HX frontend.Variable `gnark:",public"` // sha256(x_e) mod 2^248

	X      [NStmt]frontend.Variable
	BAct   []frontend.Variable
	BProof []Prf
	BWit   []Wit
	CAct   []frontend.Variable
	CClass []frontend.Variable
	CTo    []frontend.Variable
	CProof []Prf
	CWit   []Wit
}

// New allocates the circuit; batchVK and classVKs come from ValueOfVerifyingKeyFixed,
// and the inner constraint systems give the placeholder shapes.
func New(p Params, batchVK VK, classVKs []VK, batchCS, ccCS constraint.ConstraintSystem) *Circuit {
	batchPh := func() Prf { return stdgroth16.PlaceholderProof[g1, g2](batchCS) }
	ccPh := func() Prf { return stdgroth16.PlaceholderProof[g1, g2](ccCS) }
	batchWit := stdgroth16.PlaceholderWitness[fr](batchCS)
	ccWit := stdgroth16.PlaceholderWitness[fr](ccCS)
	c := &Circuit{P: p, BatchVK: batchVK, ClassVKs: classVKs}
	c.BAct, c.BProof, c.BWit = make([]frontend.Variable, p.L), make([]Prf, p.L), make([]Wit, p.L)
	for j := 0; j < p.L; j++ {
		c.BProof[j], c.BWit[j] = batchPh(), cloneWit(batchWit)
	}
	c.CAct, c.CClass, c.CTo = make([]frontend.Variable, p.Q), make([]frontend.Variable, p.Q), make([]frontend.Variable, p.Q)
	c.CProof, c.CWit = make([]Prf, p.Q), make([]Wit, p.Q)
	for q := 0; q < p.Q; q++ {
		c.CProof[q], c.CWit[q] = ccPh(), cloneWit(ccWit)
	}
	return c
}

func cloneWit(w Wit) Wit {
	return Wit{Public: append([]emulated.Element[fr]{}, w.Public...)}
}

// native turns an emulated BLS12-377 scalar of an inner public witness into
// its native value and asserts the representation is canonical (each limb
// below 2^64, value below the BLS12-377 scalar modulus). It uses no emulated
// arithmetic, whose deferred range checks would add a commitment.
func native(api frontend.API, x *emulated.Element[fr]) frontend.Variable {
	var acc frontend.Variable = 0
	nb := fr{}.BitsPerLimb()
	m := big.NewInt(1)
	for _, l := range x.Limbs {
		api.ToBinary(l, int(nb))
		acc = api.Add(acc, api.Mul(l, new(big.Int).Set(m)))
		m.Lsh(m, nb)
	}
	rm1 := new(big.Int).Sub(fr{}.Modulus(), big.NewInt(1))
	api.AssertIsLessOrEqual(acc, rm1)
	return acc
}

// plainAPI hides the builder's commitment interface, so that range checks
// fall back to bit decompositions and the aggregator proof carries no
// commitment: verifying a commitment inside the BN254 wrap costs ~2.4M
// constraints, far more than the bit decompositions cost here.
type plainAPI struct{ frontend.API }

// mux returns xs[idx] for idx in [0, len(xs)) and asserts the range.
func mux(api frontend.API, idx frontend.Variable, xs []frontend.Variable) frontend.Variable {
	var r, hit frontend.Variable = 0, 0
	for i, x := range xs {
		e := api.IsZero(api.Sub(idx, i))
		r = api.Add(r, api.Mul(e, x))
		hit = api.Add(hit, e)
	}
	api.AssertIsEqual(hit, 1)
	return r
}

// Define implements the aggregation relation.
func (c *Circuit) Define(capi frontend.API) error {
	api := frontend.API(plainAPI{capi})
	p := c.P
	v, err := stdgroth16.NewVerifier[fr, g1, g2, gt](api)
	if err != nil {
		return err
	}
	// ---- batches chain from X start to X end
	cur := map[int]frontend.Variable{iN1: c.X[iN0], iAcc1: c.X[iAcc0], iVN1: c.X[iVN0], iV1: c.X[iV0], iSt1: c.X[iSt0], iCnt1: c.X[iCnt0], iFl1: c.X[iFl0]}
	pairs := [][2]int{{iN0, iN1}, {iAcc0, iAcc1}, {iVN0, iVN1}, {iV0, iV1}, {iSt0, iSt1}, {iCnt0, iCnt1}, {iFl0, iFl1}}
	var tCm, tB []frontend.Variable
	pis := make([]frontend.Variable, 0, p.L*p.B)
	for j := 0; j < p.L; j++ {
		a := c.BAct[j]
		api.AssertIsBoolean(a)
		if j > 0 {
			api.AssertIsEqual(api.Mul(a, api.Sub(1, c.BAct[j-1])), 0) // active prefix
		}
		ok, err := v.IsValidProof(c.BatchVK, c.BProof[j], c.BWit[j])
		if err != nil {
			return err
		}
		api.AssertIsEqual(api.Mul(a, api.Sub(1, ok)), 0)
		w := make([]frontend.Variable, len(c.BWit[j].Public))
		for i := range w {
			w[i] = native(api, &c.BWit[j].Public[i])
		}
		for _, pr := range pairs {
			api.AssertIsEqual(api.Mul(a, api.Sub(w[pr[0]], cur[pr[1]])), 0)
			cur[pr[1]] = api.Select(a, w[pr[1]], cur[pr[1]])
		}
		for _, k := range []int{iNu, iRmap, iRreg} {
			api.AssertIsEqual(api.Mul(a, api.Sub(w[k], c.X[k])), 0)
		}
		for i := 0; i < p.B; i++ {
			tCm = append(tCm, w[NStmt+i])
			tB = append(tB, w[NStmt+p.B+i])
			pis = append(pis, api.Mul(a, w[NStmt+2*p.B+i]))
		}
	}
	for _, pr := range pairs {
		api.AssertIsEqual(cur[pr[1]], c.X[pr[1]])
	}
	// ---- CellCover proofs: public (cm, nu, rmap, rreg, b)
	cover := make([]frontend.Variable, p.L*p.B)
	for i := range cover {
		cover[i] = 0
	}
	for q := 0; q < p.Q; q++ {
		a := c.CAct[q]
		api.AssertIsBoolean(a)
		vk, err := v.SwitchVerificationKey(c.CClass[q], c.ClassVKs)
		if err != nil {
			return err
		}
		ok, err := v.IsValidProof(vk, c.CProof[q], c.CWit[q])
		if err != nil {
			return err
		}
		api.AssertIsEqual(api.Mul(a, api.Sub(1, ok)), 0)
		w := make([]frontend.Variable, 5)
		for i := range w {
			w[i] = native(api, &c.CWit[q].Public[i])
		}
		api.AssertIsEqual(api.Mul(a, api.Sub(w[0], mux(api, c.CTo[q], tCm))), 0)
		api.AssertIsEqual(api.Mul(a, api.Sub(w[4], mux(api, c.CTo[q], tB))), 0)
		api.AssertIsEqual(api.Mul(a, api.Sub(1, mux(api, c.CTo[q], pis))), 0)
		api.AssertIsEqual(api.Mul(a, api.Sub(w[1], c.X[iNu])), 0)
		api.AssertIsEqual(api.Mul(a, api.Sub(w[2], c.X[iRmap])), 0)
		api.AssertIsEqual(api.Mul(a, api.Sub(w[3], c.X[iRreg])), 0)
		for i := range cover {
			cover[i] = api.Add(cover[i], api.Mul(a, api.IsZero(api.Sub(c.CTo[q], i))))
		}
	}
	// every plot slot of an active batch is covered exactly once
	for i := range cover {
		api.AssertIsEqual(cover[i], pis[i])
	}
	// ---- HX = sha256(x_e as 32-byte big-endian words) mod 2^248
	var msg []frontend.Variable
	for _, x := range c.X {
		bits := api.ToBinary(x, 256)
		for k := 255; k >= 0; k-- {
			msg = append(msg, bits[k])
		}
	}
	d := (&gad.G{API: api}).SHA256(msg)
	api.AssertIsEqual(api.FromBinary(reverse(d[8:])...), c.HX)
	return nil
}

func reverse(b []frontend.Variable) []frontend.Variable {
	r := make([]frontend.Variable, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}
