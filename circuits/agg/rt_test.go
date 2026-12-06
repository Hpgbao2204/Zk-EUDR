package agg

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/rangecheck"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/consensys/gnark/test"
)

type rtInner struct {
	A frontend.Variable `gnark:",public"`
	S frontend.Variable
}

func (c *rtInner) Define(api frontend.API) error {
	rangecheck.New(api).Check(c.S, 20)
	api.AssertIsEqual(api.Mul(c.S, c.S), c.A)
	return nil
}

type rtOuter struct {
	P     Prf
	W     Wit
	VK    VK   `gnark:"-"`
	Fixed bool `gnark:"-"`
	VKW   VK
}

func (c *rtOuter) Define(api frontend.API) error {
	v, _ := stdgroth16.NewVerifier[fr_, g1, g2, gt](api)
	vk := c.VKW
	if c.Fixed {
		vk = c.VK
	}
	return v.AssertProof(vk, c.P, c.W)
}

func TestRecursionCommit(t *testing.T) {
	cs, pk, vk := setup(t, &rtInner{})
	pr := prove(t, cs, pk, &rtInner{A: 9, S: 3})
	p, _ := stdgroth16.ValueOfProof[g1, g2](pr.Proof)
	w, _ := stdgroth16.ValueOfWitness[fr_](pr.Public)
	fvk, _ := stdgroth16.ValueOfVerifyingKeyFixed[g1, g2, gt](vk)
	wvk, _ := stdgroth16.ValueOfVerifyingKey[g1, g2, gt](vk)
	for _, fixed := range []bool{false, true} {
		circ := &rtOuter{P: stdgroth16.PlaceholderProof[g1, g2](cs), W: stdgroth16.PlaceholderWitness[fr_](cs), VK: fvk, Fixed: fixed, VKW: stdgroth16.PlaceholderVerifyingKey[g1, g2, gt](cs)}
		a := &rtOuter{P: p, W: w, VKW: wvk}
		if err := test.IsSolved(circ, a, ecc.BW6_761.ScalarField()); err != nil {
			t.Errorf("fixed=%v: %v", fixed, err)
		}
	}
	_ = sw_bls12377.G1Affine{}
}
