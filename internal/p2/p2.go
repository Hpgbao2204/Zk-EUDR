// Package p2 holds the native Poseidon2 helpers over the BLS12-377 scalar
// field that match the in-circuit gadgets bit for bit.
package p2

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr/poseidon2"
)

var comp = poseidon2.NewCompressor(poseidon2.NewDefaultPermutation())

// Compress is the 2-to-1 Merkle node function.
func Compress(l, r fr.Element) fr.Element {
	var d fr.Element
	comp.CompressField(&d, &l, &r)
	return d
}

// Hash is the Merkle-Damgard hash of a fixed-length list of elements.
func Hash(xs ...fr.Element) fr.Element {
	h := poseidon2.NewHasher()
	h.WriteElements(xs...)
	return h.SumDigest()
}

// E converts integers to field elements.
func E(v int64) fr.Element {
	var e fr.Element
	if v >= 0 {
		e.SetUint64(uint64(v))
	} else {
		e.SetInt64(v)
	}
	return e
}

// B converts a big integer.
func B(v *big.Int) fr.Element { var e fr.Element; e.SetBigInt(v); return e }

// Tree is a complete binary Merkle tree with Compress as node function.
type Tree struct {
	Depth  int
	Levels [][]fr.Element // Levels[0] = leaves, Levels[Depth] = [root]
}

// NewTree builds a tree over leaves, padding with zero elements to 2^depth.
func NewTree(leaves []fr.Element, depth int) *Tree {
	n := 1 << depth
	if len(leaves) > n {
		panic("p2: too many leaves for depth")
	}
	l0 := make([]fr.Element, n)
	copy(l0, leaves)
	t := &Tree{Depth: depth, Levels: [][]fr.Element{l0}}
	for d := 0; d < depth; d++ {
		prev := t.Levels[d]
		next := make([]fr.Element, len(prev)/2)
		for i := range next {
			next[i] = Compress(prev[2*i], prev[2*i+1])
		}
		t.Levels = append(t.Levels, next)
	}
	return t
}

func (t *Tree) Root() fr.Element { return t.Levels[t.Depth][0] }

// Path returns the sibling path of leaf idx, bottom-up.
func (t *Tree) Path(idx int) []fr.Element {
	p := make([]fr.Element, t.Depth)
	for d := 0; d < t.Depth; d++ {
		p[d] = t.Levels[d][idx^1]
		idx >>= 1
	}
	return p
}

// Set updates one leaf and its path to the root.
func (t *Tree) Set(idx int, v fr.Element) {
	t.Levels[0][idx] = v
	for d := 0; d < t.Depth; d++ {
		idx >>= 1
		t.Levels[d+1][idx] = Compress(t.Levels[d][2*idx], t.Levels[d][2*idx+1])
	}
}

// Verify checks a path natively.
func Verify(root, leaf fr.Element, idx int, path []fr.Element) bool {
	cur := leaf
	for _, s := range path {
		if idx&1 == 0 {
			cur = Compress(cur, s)
		} else {
			cur = Compress(s, cur)
		}
		idx >>= 1
	}
	return cur.Equal(&root)
}
