// Package imt is an append-only Merkle tree of fixed depth padded with zero
// leaves. Appending at position n is proved with the siblings of n: the root
// with a zero leaf at n must equal the old root, and the root with the new leaf
// is the new root, so no frontier has to be carried between proofs.
package imt

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"

	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// Tree is an append-only tree.
type Tree struct {
	Depth int
	N     uint64
	zero  []fr.Element
	front []fr.Element // front[l] = last left node at level l
	root  fr.Element
}

// New returns an empty tree.
func New(depth int) *Tree {
	z := make([]fr.Element, depth+1)
	for i := 1; i <= depth; i++ {
		z[i] = p2.Compress(z[i-1], z[i-1])
	}
	return &Tree{Depth: depth, zero: z, front: make([]fr.Element, depth), root: z[depth]}
}

// Root of the padded tree.
func (t *Tree) Root() fr.Element { return t.root }

// Append adds a leaf and returns the siblings of its position (bottom-up).
func (t *Tree) Append(leaf fr.Element) []fr.Element {
	n := t.N
	sib := make([]fr.Element, t.Depth)
	cur := leaf
	for l := 0; l < t.Depth; l++ {
		if (n>>l)&1 == 1 {
			sib[l] = t.front[l]
			cur = p2.Compress(sib[l], cur)
		} else {
			sib[l] = t.zero[l]
			t.front[l] = cur
			cur = p2.Compress(cur, sib[l])
		}
	}
	t.root = cur
	t.N++
	return sib
}
