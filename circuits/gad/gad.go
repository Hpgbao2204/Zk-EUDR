// Package gad holds circuit gadgets shared by the batch and aggregation circuits.
package gad

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/poseidon2"
	"github.com/consensys/gnark/std/math/bits"
	perm "github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/rangecheck"
)

func init() { solver.RegisterHint(LessHint) }

// LessHint returns 1 iff in[0] < in[1].
func LessHint(_ *big.Int, in, out []*big.Int) error {
	if in[0].Cmp(in[1]) < 0 {
		out[0].SetInt64(1)
	} else {
		out[0].SetInt64(0)
	}
	return nil
}

// G bundles the API with a range checker and a Poseidon2 permutation.
type G struct {
	API frontend.API
	RC  frontend.Rangechecker
	pm  *perm.Permutation
}

// New returns the gadgets for api.
func New(api frontend.API) *G {
	pm, err := perm.NewPoseidon2(api)
	if err != nil {
		panic(err)
	}
	return &G{API: api, RC: rangecheck.New(api), pm: pm}
}

// Lt returns 1 iff a < b for values below 2^nb.
func (g *G) Lt(a, b frontend.Variable, nb int) frontend.Variable {
	r, err := g.API.Compiler().NewHint(LessHint, 1, a, b)
	if err != nil {
		panic(err)
	}
	c := r[0]
	g.API.AssertIsBoolean(c)
	g.RC.Check(g.API.Select(c, g.API.Sub(b, a, 1), g.API.Sub(a, b)), nb)
	return c
}

// Geq0 asserts 0 <= v < 2^nb.
func (g *G) Geq0(v frontend.Variable, nb int) { g.RC.Check(v, nb) }

// Hash is the Merkle-Damgard Poseidon2 hash (matches p2.Hash).
func (g *G) Hash(xs ...frontend.Variable) frontend.Variable {
	h, err := poseidon2.New(g.API)
	if err != nil {
		panic(err)
	}
	h.Write(xs...)
	return h.Sum()
}

// Compress is the 2-to-1 node function (matches p2.Compress).
func (g *G) Compress(l, r frontend.Variable) frontend.Variable { return g.pm.Compress(l, r) }

// Root recomputes a Merkle root from a leaf, position bits (LSB first) and siblings.
func (g *G) Root(leaf frontend.Variable, pos []frontend.Variable, sib []frontend.Variable) frontend.Variable {
	cur := leaf
	for d, s := range sib {
		l := g.API.Select(pos[d], s, cur)
		r := g.API.Select(pos[d], cur, s)
		cur = g.Compress(l, r)
	}
	return cur
}

// Root2 recomputes two roots that share position and siblings (old and new leaf).
func (g *G) Root2(a, b frontend.Variable, pos []frontend.Variable, sib []frontend.Variable) (frontend.Variable, frontend.Variable) {
	return g.Root(a, pos, sib), g.Root(b, pos, sib)
}

// Bits returns the n low bits of v (n < field size).
func (g *G) Bits(v frontend.Variable, n int) []frontend.Variable { return g.API.ToBinary(v, n) }

// KeyBits returns the d low bits of the canonical decomposition of a field element.
func (g *G) KeyBits(v frontend.Variable, d int) []frontend.Variable {
	return bits.ToBinary(g.API, v)[:d]
}
