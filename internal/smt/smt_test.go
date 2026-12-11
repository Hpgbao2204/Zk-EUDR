package smt

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"

	"github.com/Hpgbao2204/zk-eudr/internal/imt"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

type p2Elem = fr.Element

func ptr(e fr.Element) *fr.Element { return &e }

func TestSMTAndIMT(t *testing.T) {
	for _, d := range []int{16, 64, 100, 128} {
		checkSMT(t, d)
	}
	checkIMT(t)
}

func checkSMT(t *testing.T, depth int) {
	tr := New(depth)
	for i := int64(0); i < 50; i++ {
		k := p2.Hash(p2.E(i))
		op, err := tr.Update(k, p2.E(i*3))
		if err != nil {
			continue
		}
		// recompute old and new roots from the op
		old := p2.E(0)
		if op.Present {
			old = p2.Hash(op.Key, op.OldVal)
		}
		nw := p2.Hash(op.Key, op.NewVal)
		pos := tr.Pos(k)
		for l, s := range op.Siblings {
			if pos.bit(l) == 1 {
				old, nw = p2.Compress(s, old), p2.Compress(s, nw)
			} else {
				old, nw = p2.Compress(old, s), p2.Compress(nw, s)
			}
		}
		if !old.Equal(&op.OldRoot) || !nw.Equal(&op.NewRoot) || !nw.Equal(ptr(tr.Root())) {
			t.Fatalf("smt depth %d: root mismatch at %d", depth, i)
		}
		if v, ok := tr.Get(k); !ok || !v.Equal(ptr(p2.E(i*3))) {
			t.Fatalf("smt depth %d: get %d", depth, i)
		}
	}
}

func checkIMT(t *testing.T) {
	m := imt.New(10)
	var leaves []p2Elem
	for i := int64(0); i < 37; i++ {
		lf := p2.E(i + 100)
		m.Append(lf)
		leaves = append(leaves, lf)
	}
	ref := p2.NewTree(leaves, 10).Root()
	if r := m.Root(); !r.Equal(&ref) {
		t.Fatal("imt root differs from full tree")
	}
}
