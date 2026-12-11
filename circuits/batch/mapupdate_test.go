package batch

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// TestHarvestLotAcrossMapUpdate replays a harvest and a later lot that straddle
// a map update, and a plot certified only after its harvest. The verdict of a
// harvest is fixed when the harvest is registered and stored with its residual
// (key H(3, nf), value 2*omega + b), so the lot reads it after the update.
//
// epoch 1 (map nu1): plot A pass; harvest hA of A (pass); harvest hB of B,
//
//	which has no plot verdict yet (default flag).
//
// map update: nu1 -> nu2.
// epoch 2 (map nu2): plot B pass (late certification); harvest hA2 of A, not
//
//	re-proved under nu2 (flag); lot L1 from hA (pass); lot L2 from hB (flag,
//	the late certification does not clear it); lot L3 from hA2 (flag).
func TestHarvestLotAcrossMapUpdate(t *testing.T) {
	w := newWorld(t)
	f := ecc.BLS12_377.ScalarField()
	nu1, nu2 := w.st.Nu, p2.E(78)

	hA := w.harvest(w.cmA, 0, 100)
	hB := w.harvest(w.cmB, 1, 80)
	c1, _, s1, err := w.st.Batch([]*Record{{Kind: KindPlot, Cm: w.cmA, B: 1}, hA, hB})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c1, f); err != nil {
		t.Fatalf("epoch 1: %v", err)
	}
	if s1.Cnt != 3 || s1.Fl != 1 {
		t.Fatalf("epoch 1 counts %d/%d, want 3/1", s1.Cnt, s1.Fl)
	}

	// map update between epochs: the contract stores the new nu, and every
	// later batch is proved against it
	w.st.Nu = nu2
	if nu1 == nu2 {
		t.Fatal("same map version")
	}

	nfA, nfB := w.p.Nf(hA), w.p.Nf(hB)
	hA2 := w.harvest(w.cmA, 0, 50)
	hA2.Nonce = p2.E(4242)
	hA2.Sig = w.coop.Sign(w.p.Hash(hA2, w.st.Nu))
	nfA2 := w.p.Nf(hA2)
	l1 := w.lot([]Input{{Nf: nfA, Q: 60, Gamma: 0}}, 60, []int64{10, 20})
	l2 := w.lot([]Input{{Nf: nfB, Q: 40, Gamma: 0}}, 40, []int64{11, 21})

	recs := []*Record{{Kind: KindPlot, Cm: w.cmB, B: 1}, hA2, l1, l2}
	verdicts := make([]int64, 0, len(recs)+1)
	for _, r := range recs {
		v, err := w.verdictOf(r)
		if err != nil {
			t.Fatal(err)
		}
		verdicts = append(verdicts, v)
	}
	want := []int64{1, 0, 1, 0}
	for i := range want {
		if verdicts[i] != want[i] {
			t.Fatalf("record %d verdict %d, want %d", i, verdicts[i], want[i])
		}
	}

	// the same records proved as batch leaves of epoch 2
	w2 := newWorld(t)
	w2.coop, w2.trader = w.coop, w.trader
	w2.st = NewState(w.p, nu1, w.st.Rmap, w.st.Reg)
	if _, _, _, err := w2.st.Batch([]*Record{{Kind: KindPlot, Cm: w.cmA, B: 1}, hA, hB}); err != nil {
		t.Fatal(err)
	}
	w2.st.Nu = nu2
	c2, s2a, s2, err := w2.st.Batch(recs)
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c2, f); err != nil {
		t.Fatalf("epoch 2: %v", err)
	}
	if s2a.N != 3 || s2.Cnt != 7 || s2.Fl != 3 {
		t.Fatalf("epoch 2 counts n=%d cnt=%d fl=%d, want 3/7/3", s2a.N, s2.Cnt, s2.Fl)
	}
	l3 := w2.lot([]Input{{Nf: nfA2, Q: 50, Gamma: 0}}, 50, []int64{12})
	c3, _, s3, err := w2.st.Batch([]*Record{l3})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c3, f); err != nil {
		t.Fatalf("epoch 2, lot from re-harvest: %v", err)
	}
	if s3.Fl != 4 {
		t.Fatalf("lot from a harvest without a verdict under nu2 passed")
	}

	// the stored harvest verdict cannot be changed by a prover: flipping the
	// verdict bit of the lot's input in the witness breaks the state path
	c2b := *c2
	c2b.S = append([]Slot{}, c2.S...)
	sl := c2b.S[3]
	sl.InB = append(sl.InB[:0:0], sl.InB...)
	sl.InB[0] = 1
	c2b.S[3] = sl
	if test.IsSolved(New(w.p), &c2b, f) == nil {
		t.Fatal("flipped harvest verdict accepted")
	}
}

// verdictOf applies one record to a scratch copy of the state history and
// returns its verdict, by replaying it on the live state.
func (w *world) verdictOf(r *Record) (int64, error) {
	_, _, v, err := w.st.Apply(r)
	return v, err
}
