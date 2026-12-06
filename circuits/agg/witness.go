package agg

import (
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

// Proof is an inner proof with its public witness.
type Proof struct {
	Proof  groth16.Proof
	Public witness.Witness
}

// CC is a CellCover proof of a class that covers plot slot To = j*B + i.
type CC struct {
	Proof
	Class, To int
}

// StatementHash is sha256 over the 32-byte big-endian statement words, mod 2^248.
func StatementHash(x [NStmt]*big.Int) *big.Int {
	h := sha256.New()
	for _, v := range x {
		var b [32]byte
		v.FillBytes(b[:])
		h.Write(b[:])
	}
	d := h.Sum(nil)
	return new(big.Int).SetBytes(d[1:])
}

// Assign builds the aggregator witness. Unused batch and CellCover slots are
// filled with the dummy proofs, inactive.
func Assign(p Params, x [NStmt]*big.Int, bs []Proof, ccs []CC, dummyB Proof, dummyC CC) (*Circuit, error) {
	if len(bs) == 0 || len(bs) > p.L || len(ccs) > p.Q {
		return nil, fmt.Errorf("agg: %d batches (L=%d), %d CellCover proofs (Q=%d)", len(bs), p.L, len(ccs), p.Q)
	}
	c := &Circuit{P: p, BAct: make([]frontend.Variable, p.L), BProof: make([]Prf, p.L), BWit: make([]Wit, p.L),
		CAct: make([]frontend.Variable, p.Q), CClass: make([]frontend.Variable, p.Q), CTo: make([]frontend.Variable, p.Q),
		CProof: make([]Prf, p.Q), CWit: make([]Wit, p.Q)}
	for i, v := range x {
		c.X[i] = v
	}
	c.HX = StatementHash(x)
	for j := 0; j < p.L; j++ {
		src, act := dummyB, 0
		if j < len(bs) {
			src, act = bs[j], 1
		}
		pr, err := stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](src.Proof)
		if err != nil {
			return nil, err
		}
		w, err := stdgroth16.ValueOfWitness[sw_bls12377.ScalarField](src.Public)
		if err != nil {
			return nil, err
		}
		c.BAct[j], c.BProof[j], c.BWit[j] = act, pr, w
	}
	for q := 0; q < p.Q; q++ {
		src, act := dummyC, 0
		if q < len(ccs) {
			src, act = ccs[q], 1
		}
		pr, err := stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](src.Proof.Proof)
		if err != nil {
			return nil, err
		}
		w, err := stdgroth16.ValueOfWitness[sw_bls12377.ScalarField](src.Public)
		if err != nil {
			return nil, err
		}
		c.CAct[q], c.CClass[q], c.CTo[q], c.CProof[q], c.CWit[q] = act, src.Class, src.To, pr, w
	}
	return c, nil
}
