// Package wrap is the BN254 Groth16 wrap of one epoch-aggregator proof
// (BW6-761, verified with emulated arithmetic). Its only public input is the
// statement digest HX, which the settlement contract recomputes with SHA-256.
package wrap

import (
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bw6761"
	"github.com/consensys/gnark/std/math/emulated"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

type (
	fr  = sw_bw6761.ScalarField
	g1  = sw_bw6761.G1Affine
	g2  = sw_bw6761.G2Affine
	gt  = sw_bw6761.GTEl
	VK  = stdgroth16.VerifyingKey[g1, g2, gt]
	Prf = stdgroth16.Proof[g1, g2]
	Wit = stdgroth16.Witness[fr]
)

// Circuit wraps one aggregator proof.
type Circuit struct {
	VK VK                `gnark:"-"`
	HX frontend.Variable `gnark:",public"`
	P  Prf
	W  Wit
}

// New allocates the wrap for an aggregator constraint system and its fixed key.
func New(aggCS constraint.ConstraintSystem, vk VK) *Circuit {
	return &Circuit{VK: vk, P: stdgroth16.PlaceholderProof[g1, g2](aggCS), W: stdgroth16.PlaceholderWitness[fr](aggCS)}
}

// Define verifies the proof and binds its single public input to HX.
func (c *Circuit) Define(api frontend.API) error {
	v, err := stdgroth16.NewVerifier[fr, g1, g2, gt](api)
	if err != nil {
		return err
	}
	if err := v.AssertProof(c.VK, c.P, c.W, stdgroth16.WithSubgroupCheck()); err != nil {
		return err
	}
	f, err := emulated.NewField[fr](api)
	if err != nil {
		return err
	}
	bits := f.ToBitsCanonical(&c.W.Public[0])
	for _, b := range bits[248:] {
		api.AssertIsEqual(b, 0)
	}
	api.AssertIsEqual(api.FromBinary(bits[:248]...), c.HX)
	return nil
}
