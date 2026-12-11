package batch

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/test"
)

// TestStateDepth128 runs a plot, two harvests and a lot with a state tree of
// depth 128, the depth the paper recommends above about a million state keys.
func TestStateDepth128(t *testing.T) {
	w := newWorldDS(t, 128)
	hA := w.harvest(w.cmA, 0, 100)
	c1, _, s1, err := w.st.Batch([]*Record{{Kind: KindPlot, Cm: w.cmA, B: 1}, hA, w.harvest(w.cmB, 1, 80)})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c1, ecc.BLS12_377.ScalarField()); err != nil {
		t.Fatal(err)
	}
	c2, _, s2, err := w.st.Batch([]*Record{w.lot([]Input{{Nf: w.p.Nf(hA), Q: 60, Gamma: 0}}, 60, []int64{1, 2})})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c2, ecc.BLS12_377.ScalarField()); err != nil {
		t.Fatal(err)
	}
	if s1.Fl != 1 || s2.Fl != 1 {
		t.Fatalf("flagged %d, %d; want 1, 1", s1.Fl, s2.Fl)
	}
}
