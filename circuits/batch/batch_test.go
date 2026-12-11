package batch

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

type world struct {
	p        Params
	st       *State
	coop     *Key
	trader   *Key
	cmA, cmB fr.Element
}

func newWorld(t *testing.T) *world { return newWorldDS(t, 24) }

func newWorldDS(t *testing.T, ds int) *world {
	p := Default(4)
	p.DS, p.DL, p.DV, p.DR = ds, 10, 10, 6
	w := &world{p: p, coop: NewKey(), trader: NewKey(), cmA: p2.E(1111), cmB: p2.E(2222)}
	leaves := []fr.Element{
		p2.Hash(w.cmA, w.coop.PKH(), p2.E(500)),
		p2.Hash(w.cmB, w.coop.PKH(), p2.E(500)),
		p2.Hash(p2.E(0), w.trader.PKH(), p2.E(0)),
	}
	w.st = NewState(p, p2.E(77), p2.E(88), p2.NewTree(leaves, p.DR))
	return w
}

func (w *world) harvest(cm fr.Element, reg int, wt int64) *Record {
	r := &Record{Kind: KindHarvest, Cm: cm, W: wt, Season: 2026, Cap: 500, Signer: w.coop, RegIdx: reg, Nonce: p2.E(wt*7 + int64(reg))}
	r.Sig = w.coop.Sign(w.p.Hash(r, w.st.Nu))
	return r
}

func (w *world) lot(in []Input, q int64, ts []int64) *Record {
	r := &Record{Kind: KindLot, Dds: p2.E(9), In: in, QLot: q, Ts: ts, Signer: w.trader, RegIdx: 2}
	r.Sig = w.trader.Sign(w.p.Hash(r, w.st.Nu))
	return r
}

func TestBatchChain(t *testing.T) {
	w := newWorld(t)
	// batch 1: two plot verdicts and two harvests
	hA := w.harvest(w.cmA, 0, 100)
	hB := w.harvest(w.cmB, 1, 80)
	recs := []*Record{{Kind: KindPlot, Cm: w.cmA, B: 1}, {Kind: KindPlot, Cm: w.cmB, B: 0}}
	c1, _, s1, err := w.st.Batch(append(recs, hA))
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c1, ecc.BLS12_377.ScalarField()); err != nil {
		t.Fatalf("batch 1: %v", err)
	}
	nfA := w.p.Nf(hA)
	nfB := w.p.Nf(hB)
	// batch 2: harvest B, lot from A only (pass), lot from A and B (flag), a harvest of a plot never proved
	l1 := w.lot([]Input{{Nf: nfA, Q: 40, Gamma: 0}}, 40, []int64{10, 20})
	c2, s2a, s2, err := w.st.Batch([]*Record{hB, l1})
	if err != nil {
		t.Fatal(err)
	}
	if s2a.N != s1.N {
		t.Fatal("chain broken")
	}
	if err := test.IsSolved(New(w.p), c2, ecc.BLS12_377.ScalarField()); err != nil {
		t.Fatalf("batch 2: %v", err)
	}
	l2 := w.lot([]Input{{Nf: nfA, Q: 50, Gamma: 2}, {Nf: nfB, Q: 30, Gamma: 2}}, 40, []int64{30, 25})
	c3, _, s3, err := w.st.Batch([]*Record{l2})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c3, ecc.BLS12_377.ScalarField()); err != nil {
		t.Fatalf("batch 3: %v", err)
	}
	if s3.Cnt != 6 || s3.Fl != 3 { // plot B, harvest B, lot 2
		t.Fatalf("counts %d %d (s2 %d %d)", s3.Cnt, s3.Fl, s2.Cnt, s2.Fl)
	}
	// over-consumption is refused natively
	if _, _, _, err := w.st.Batch([]*Record{w.lot([]Input{{Nf: nfA, Q: 11}}, 11, nil)}); err == nil {
		t.Fatal("over-consumption accepted")
	}
}

func TestBatchTamper(t *testing.T) {
	w := newWorld(t)
	hA := w.harvest(w.cmA, 0, 100)
	c, _, _, err := w.st.Batch([]*Record{{Kind: KindPlot, Cm: w.cmA, B: 1}, hA})
	if err != nil {
		t.Fatal(err)
	}
	f := ecc.BLS12_377.ScalarField()
	for name, mut := range map[string]func(c *Circuit){
		"flip plot verdict": func(c *Circuit) { c.PB[0] = 0 },
		"drop flag count":   func(c *Circuit) { c.Fl1 = 1 },
		"harvest weight":    func(c *Circuit) { c.S[1].W = 101 },
		"skip log record":   func(c *Circuit) { c.N1 = 1 },
		"plot as pad":       func(c *Circuit) { c.S[0].IsPlot, c.PIs[0] = 0, 0 },
	} {
		cc := *c
		cc.PB = append([]frontend.Variable{}, c.PB...)
		cc.PIs = append([]frontend.Variable{}, c.PIs...)
		cc.S = append([]Slot{}, c.S...)
		mut(&cc)
		if test.IsSolved(New(w.p), &cc, f) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestBatchSize(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	for _, b := range []int{1, 8} {
		cs, err := frontend.Compile(ecc.BLS12_377.ScalarField(), r1cs.NewBuilder, New(Default(b)))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("B=%d: %d R1CS, %d public", b, cs.GetNbConstraints(), cs.GetNbPublicVariables())
	}
}
