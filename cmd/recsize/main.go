// Command recsize measures the constraint cost of the recursion layers:
// BLS12-377 Groth16 proofs verified natively in BW6-761, and one BW6-761
// Groth16 proof verified (emulated) in BN254.
package main

import (
	"flag"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/algebra"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bw6761"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/math/emulated"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

type inner struct {
	A, B, C, D, E frontend.Variable `gnark:",public"`
	S             frontend.Variable
}

func (c *inner) Define(api frontend.API) error {
	x := api.Mul(c.S, c.S)
	for i := 0; i < 1000; i++ {
		x = api.Mul(x, c.S)
	}
	api.AssertIsEqual(api.Add(c.A, c.B, c.C, c.D, c.E), x)
	return nil
}

type outer[FR emulated.FieldParams, G1 algebra.G1ElementT, G2 algebra.G2ElementT, GT algebra.GtElementT] struct {
	Proofs []stdgroth16.Proof[G1, G2]
	Wits   []stdgroth16.Witness[FR]
	VK     stdgroth16.VerifyingKey[G1, G2, GT] `gnark:"-"`
}

func (c *outer[FR, G1, G2, GT]) Define(api frontend.API) error {
	v, err := stdgroth16.NewVerifier[FR, G1, G2, GT](api)
	if err != nil {
		return err
	}
	for i := range c.Proofs {
		if err := v.AssertProof(c.VK, c.Proofs[i], c.Wits[i]); err != nil {
			return err
		}
	}
	return nil
}

func count(field ecc.ID, plonk bool, c frontend.Circuit) int {
	var cs constraint.ConstraintSystem
	var err error
	if plonk {
		cs, err = frontend.Compile(field.ScalarField(), scs.NewBuilder[constraint.U64], c)
	} else {
		cs, err = frontend.Compile(field.ScalarField(), r1cs.NewBuilder[constraint.U64], c)
	}
	if err != nil {
		panic(err)
	}
	return cs.GetNbConstraints()
}

func main() {
	n := flag.Int("n", 1, "proofs per BW6-761 node")
	wrap := flag.Bool("wrap", false, "measure the BN254 wrap of one BW6-761 proof")
	flag.Parse()
	in, _ := frontend.Compile(ecc.BLS12_377.ScalarField(), r1cs.NewBuilder[constraint.U64], &inner{})
	_, ivk, _ := groth16.Setup(in)
	fvk, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](ivk)
	if err != nil {
		panic(err)
	}
	o := &outer[sw_bls12377.ScalarField, sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT]{VK: fvk}
	for i := 0; i < *n; i++ {
		o.Proofs = append(o.Proofs, stdgroth16.PlaceholderProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](in))
		o.Wits = append(o.Wits, stdgroth16.PlaceholderWitness[sw_bls12377.ScalarField](in))
	}
	fmt.Printf("BW6-761 verifying %d BLS12-377 Groth16 proofs: r1cs=%d\n", *n, count(ecc.BW6_761, false, o))
	if *wrap {
		inBW, _ := frontend.Compile(ecc.BW6_761.ScalarField(), r1cs.NewBuilder[constraint.U64], &inner{})
		_, bvk, _ := groth16.Setup(inBW)
		fb, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl](bvk)
		if err != nil {
			panic(err)
		}
		w := &outer[sw_bw6761.ScalarField, sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl]{
			VK:     fb,
			Proofs: []stdgroth16.Proof[sw_bw6761.G1Affine, sw_bw6761.G2Affine]{stdgroth16.PlaceholderProof[sw_bw6761.G1Affine, sw_bw6761.G2Affine](inBW)},
			Wits:   []stdgroth16.Witness[sw_bw6761.ScalarField]{stdgroth16.PlaceholderWitness[sw_bw6761.ScalarField](inBW)},
		}
		fmt.Printf("BN254 verifying 1 BW6-761 Groth16 proof: r1cs=%d scs=%d\n", count(ecc.BN254, false, w), count(ecc.BN254, true, w))
	}
}
