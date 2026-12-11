// Package smt is a sparse Merkle tree of fixed depth over Poseidon2. A key is a
// field element; its position is its low Depth bits, and the leaf stores the
// full key, H(key, value). An empty leaf is 0. Two keys with the same position
// cannot both be stored (Update fails), which costs liveness, not soundness.
package smt

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"

	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// Pos is a leaf position of up to 128 bits.
type Pos struct{ Hi, Lo uint64 }

func (p Pos) shr(n int) Pos {
	switch {
	case n == 0:
		return p
	case n >= 128:
		return Pos{}
	case n >= 64:
		return Pos{0, p.Hi >> (n - 64)}
	default:
		return Pos{p.Hi >> n, p.Lo>>n | p.Hi<<(64-n)}
	}
}

func (p Pos) bit(n int) uint64 { return p.shr(n).Lo & 1 }

type node struct {
	level int
	idx   Pos
}

// Tree is a sparse Merkle tree.
type Tree struct {
	Depth int
	zero  []fr.Element
	nodes map[node]fr.Element
	keys  map[Pos]fr.Element
	vals  map[Pos]fr.Element
}

// New returns an empty tree (Depth <= 128).
func New(depth int) *Tree {
	z := make([]fr.Element, depth+1)
	for i := 1; i <= depth; i++ {
		z[i] = p2.Compress(z[i-1], z[i-1])
	}
	return &Tree{Depth: depth, zero: z, nodes: map[node]fr.Element{}, keys: map[Pos]fr.Element{}, vals: map[Pos]fr.Element{}}
}

// Pos is the leaf position of a key.
func (t *Tree) Pos(key fr.Element) Pos {
	b := key.Bytes()
	var v Pos
	for i := 0; i < 8; i++ {
		v.Lo |= uint64(b[31-i]) << (8 * i)
		v.Hi |= uint64(b[23-i]) << (8 * i)
	}
	switch {
	case t.Depth < 64:
		v.Hi, v.Lo = 0, v.Lo&((1<<t.Depth)-1)
	case t.Depth == 64:
		v.Hi = 0
	case t.Depth < 128:
		v.Hi &= (1 << (t.Depth - 64)) - 1
	}
	return v
}

func (t *Tree) get(level int, idx Pos) fr.Element {
	if v, ok := t.nodes[node{level, idx}]; ok {
		return v
	}
	return t.zero[level]
}

// Root of the tree.
func (t *Tree) Root() fr.Element { return t.get(t.Depth, Pos{}) }

// Get returns the value of key and whether it is present.
func (t *Tree) Get(key fr.Element) (fr.Element, bool) {
	pos := t.Pos(key)
	k, ok := t.keys[pos]
	if !ok || !k.Equal(&key) {
		return fr.Element{}, false
	}
	return t.vals[pos], true
}

// Op is the witness of one access: old leaf state, new value and siblings.
type Op struct {
	Key      fr.Element
	Present  bool
	OldVal   fr.Element
	Write    bool
	NewVal   fr.Element
	Siblings []fr.Element // bottom-up
	OldRoot  fr.Element
	NewRoot  fr.Element
}

// ErrOccupied: the position of key holds another key.
var ErrOccupied = errors.New("smt: position occupied by another key")

func (t *Tree) path(pos Pos) []fr.Element {
	s := make([]fr.Element, t.Depth)
	for l := 0; l < t.Depth; l++ {
		q := pos.shr(l)
		q.Lo ^= 1
		s[l] = t.get(l, q)
	}
	return s
}

// Read records a read of key (no change).
func (t *Tree) Read(key fr.Element) (Op, error) {
	pos := t.Pos(key)
	if k, ok := t.keys[pos]; ok && !k.Equal(&key) {
		return Op{}, ErrOccupied
	}
	v, present := t.Get(key)
	r := t.Root()
	return Op{Key: key, Present: present, OldVal: v, Siblings: t.path(pos), OldRoot: r, NewRoot: r}, nil
}

// Update sets key to val and returns the witness.
func (t *Tree) Update(key, val fr.Element) (Op, error) {
	op, err := t.Read(key)
	if err != nil {
		return op, err
	}
	op.Write, op.NewVal = true, val
	pos := t.Pos(key)
	t.keys[pos], t.vals[pos] = key, val
	cur := p2.Hash(key, val)
	t.nodes[node{0, pos}] = cur
	for l := 0; l < t.Depth; l++ {
		s := op.Siblings[l]
		if pos.bit(l) == 1 {
			cur = p2.Compress(s, cur)
		} else {
			cur = p2.Compress(cur, s)
		}
		t.nodes[node{l + 1, pos.shr(l + 1)}] = cur
	}
	op.NewRoot = cur
	return op, nil
}
