// Command rq3 runs the attacks T1-T14 against the full relations and the four
// ablations, at the layer that should stop each attack, and writes one CSV row
// per (attack, variant): detected = the attack does not produce an accepted
// epoch (or the record is flagged). Small tree depths keep it fast; the
// relations are the same as in the deployed circuits.
package main

import (
	"encoding/csv"
	"flag"
	"log"
	"math/big"
	"os"
	"strconv"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/imt"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// Variant is the full system or one ablation.
type Variant struct {
	Name      string
	Abl       batch.Ablation
	NoMapTree bool
}

var variants = []Variant{
	{Name: "full"},
	{Name: "no_lcea", Abl: batch.Ablation{NoLCEA: true}},
	{Name: "no_state", Abl: batch.Ablation{NoState: true}},
	{Name: "no_c2", Abl: batch.Ablation{NoC2: true}},
	{Name: "no_map_tree", NoMapTree: true},
}

var field = ecc.BLS12_377.ScalarField()

// ---- CellCover world (T1, T3)

func ccParams(v Variant) cellcover.Params {
	return cellcover.Params{D: 16, T: 16, NTX: 4, Vmax: 6, Hmax: 10, Kmax: 4, Cmax: 4, Pmax: 48, Rho: 16, DepthMap: 8, DepthReg: 4, CoordBits: 32, NoMapTree: v.NoMapTree}
}

func ccWorld(p cellcover.Params) (*mapc.Map, *p2.Tree, *p2.Tree, cellcover.Plot) {
	m := mapc.New(p.T, p.NTX, 4, 7)
	m.SetF(6, 3, true) // a single forest cell the sliver plot grazes
	mt := m.Commit()
	// sliver: a thin triangle whose interior touches cell (6,3) but holds no vertex in it
	pl := cellcover.Plot{Poly: geom.Poly{{X: 40, Y: 50}, {X: 160, Y: 56}, {X: 40, Y: 60}}, Salt: p2.E(5), Pk: p2.E(9), Cap: 10, RegIdx: 1}
	leaves := make([]fr.Element, 1<<p.DepthReg)
	leaves[1] = cellcover.RegLeaf(cellcover.Commit(p, pl.Poly, pl.Salt), pl.Pk, pl.Cap)
	return m, mt, p2.NewTree(leaves, p.DepthReg), pl
}

func solved(c, a frontend.Circuit) bool { return test.IsSolved(c, a, field) == nil }

// T1: claim pass for a sliver plot that meets a forest cell.
func t1(v Variant) bool {
	p := ccParams(v)
	m, mt, reg, pl := ccWorld(p)
	pol := geom.Policy{Kappa: 0, KappaL: -1}
	res, err := cellcover.Assign(p, pl, reg, m, mt, pol)
	if err != nil {
		log.Fatal(err)
	}
	if res.Pass {
		log.Fatal("T1 setup: sliver plot should be flagged")
	}
	vk, ck := geom.VertexCells(pl.Poly, p.D, m)
	_ = ck
	if vk != 0 {
		log.Fatal("T1 setup: a vertex lies in the forest cell")
	}
	res.Assignment.B = 1
	return !solved(cellcover.New(p), res.Assignment)
}

// T3: open the plot's rows against a forged map without the forest cell.
func t3(v Variant) bool {
	p := ccParams(v)
	m, mt, reg, pl := ccWorld(p)
	fake := mapc.New(p.T, p.NTX, 4, 7)
	res, err := cellcover.Assign(p, pl, reg, fake, mt, geom.Policy{Kappa: 0, KappaL: -1})
	if err != nil {
		log.Fatal(err)
	}
	_ = m
	if !res.Pass {
		log.Fatal("T3 setup: forged map should give pass")
	}
	return !solved(cellcover.New(p), res.Assignment)
}

// ---- ledger world (T4-T10)

type world struct {
	p             batch.Params
	coop, trader  *batch.Key
	cmA, cmB, cmC fr.Element
	reg           *p2.Tree
}

func newWorld(v Variant) *world {
	p := batch.Default(4)
	p.DS, p.DL, p.DV, p.DR = 24, 10, 10, 6
	p.Abl = v.Abl
	w := &world{p: p, coop: batch.NewKey(), trader: batch.NewKey(), cmA: p2.E(101), cmB: p2.E(202), cmC: p2.E(303)}
	leaves := []fr.Element{
		p2.Hash(w.cmA, w.coop.PKH(), p2.E(500)),
		p2.Hash(w.cmB, w.coop.PKH(), p2.E(500)),
		p2.Hash(w.cmC, w.coop.PKH(), p2.E(500)),
		p2.Hash(p2.E(0), w.trader.PKH(), p2.E(0)),
	}
	w.reg = p2.NewTree(leaves, p.DR)
	return w
}

func (w *world) state() *batch.State { return batch.NewState(w.p, p2.E(77), p2.E(88), w.reg) }

func (w *world) harvest(cm fr.Element, reg int, wt, nonce int64) *batch.Record {
	r := &batch.Record{Kind: batch.KindHarvest, Cm: cm, W: wt, Season: 2026, Cap: 500, Nonce: p2.E(nonce), Signer: w.coop, RegIdx: reg}
	r.Sig = w.coop.Sign(w.p.Hash(r, p2.E(77)))
	return r
}

func (w *world) lot(in []batch.Input, q int64) *batch.Record {
	r := &batch.Record{Kind: batch.KindLot, Dds: p2.E(q), In: in, QLot: q, Ts: []int64{1, 2}, Signer: w.trader, RegIdx: 3}
	r.Sig = w.trader.Sign(w.p.Hash(r, p2.E(77)))
	return r
}

// trueLog is what the listeners committed: plot A pass, plot B flag, a
// harvest of B and a lot from it (both flagged).
func (w *world) trueLog() []*batch.Record {
	hB := w.harvest(w.cmB, 1, 100, 1)
	return []*batch.Record{
		{Kind: batch.KindPlot, Cm: w.cmA, B: 1},
		{Kind: batch.KindPlot, Cm: w.cmB, B: 0},
		hB,
		w.lot([]batch.Input{{Nf: w.p.Nf(hB), Q: 40}}, 40),
	}
}

func accOf(p batch.Params, recs []*batch.Record) fr.Element {
	t := imt.New(p.DL)
	for _, r := range recs {
		t.Append(p.Hash(r, p2.E(77)))
	}
	return t.Root()
}

// operator proves recs; the contract compares Acc with the signed checkpoint
// unless LCEA is ablated.
func (w *world) operator(v Variant, recs []*batch.Record) bool {
	st := w.state()
	c, _, s1, err := st.Batch(recs)
	if err != nil {
		log.Fatal(err)
	}
	ok := solved(batch.New(w.p), c)
	signed := accOf(w.p, w.trueLog())
	if !v.Abl.NoLCEA && !s1.Acc.Equal(&signed) {
		ok = false
	}
	return !ok
}

func t4(v Variant) bool { w := newWorld(v); return w.operator(v, w.trueLog()[:3]) }
func t5(v Variant) bool {
	w := newWorld(v)
	l := w.trueLog()
	return w.operator(v, []*batch.Record{l[1], l[0], l[2], l[3]}[:3]) // reorder and drop the lot
}
func t6(v Variant) bool {
	w := newWorld(v)
	l := w.trueLog()
	hA := w.harvest(w.cmA, 0, 50, 9) // never submitted to the ledger
	return w.operator(v, []*batch.Record{l[0], l[1], hA, l[2]})
}

// T7: declare more than the capacity of compliant plot A (laundering volume).
func t7(v Variant) bool {
	w := newWorld(v)
	st := w.state()
	st.Permissive = true
	recs := []*batch.Record{{Kind: batch.KindPlot, Cm: w.cmA, B: 1}, w.harvest(w.cmA, 0, 450, 1), w.harvest(w.cmA, 0, 300, 2)}
	c, _, _, err := st.Batch(recs)
	if err != nil {
		log.Fatal(err)
	}
	o := &c.S[2].Ops[1] // claim the season's volume so far is zero
	o.Present, o.OldVal, o.NewVal = 0, 0, 300
	return !solved(batch.New(w.p), c)
}

// T8: consume a harvest twice beyond its residual volume.
func t8(v Variant) bool {
	w := newWorld(v)
	st := w.state()
	st.Permissive = true
	hA := w.harvest(w.cmA, 0, 100, 1)
	nf := w.p.Nf(hA)
	recs := []*batch.Record{{Kind: batch.KindPlot, Cm: w.cmA, B: 1}, hA, w.lot([]batch.Input{{Nf: nf, Q: 80}}, 80), w.lot([]batch.Input{{Nf: nf, Q: 80}}, 80)}
	c, _, _, err := st.Batch(recs)
	if err != nil {
		log.Fatal(err)
	}
	s := &c.S[3] // claim the full residual is still there
	s.InOmega[0] = 100
	s.Ops[0].OldVal = 2*100 + 1
	s.Ops[0].NewVal = 2*20 + 1
	return !solved(batch.New(w.p), c)
}

// T9: a lot that outputs more than its inputs times the factor.
func t9(v Variant) bool {
	w := newWorld(v)
	st := w.state()
	st.Permissive = true
	hA := w.harvest(w.cmA, 0, 100, 1)
	recs := []*batch.Record{{Kind: batch.KindPlot, Cm: w.cmA, B: 1}, hA, w.lot([]batch.Input{{Nf: w.p.Nf(hA), Q: 40, Gamma: 2}}, 40)}
	c, _, _, err := st.Batch(recs)
	if err != nil {
		log.Fatal(err)
	}
	return !solved(batch.New(w.p), c)
}

// T10: a harvest of plot C, which never had a plot verdict, must be flagged;
// the attack succeeds if an accepted batch reports it as passing.
func t10(v Variant) bool {
	w := newWorld(v)
	st := w.state()
	root0 := st.St.Root()
	if v.Abl.NoState {
		st.ForgeCache(w.cmC, 1) // the prover invents a cached pass
	}
	c, _, s1, err := st.Batch([]*batch.Record{w.harvest(w.cmC, 2, 100, 1)})
	if err != nil {
		log.Fatal(err)
	}
	c.St0 = fe(root0) // the contract still checks the start root
	accepted := solved(batch.New(w.p), c)
	return !(accepted && s1.Fl == 0)
}

func fe(e fr.Element) *big.Int { var b big.Int; e.BigInt(&b); return &b }

func main() {
	out := flag.String("out", "results/rq3_attacks.csv", "output CSV")
	flag.Parse()
	type attack struct {
		id, name, goal, layer string
		fn                    func(Variant) bool
	}
	attacks := []attack{
		{"T1", "sliver plot over forest cell", "A1", "cellcover", t1},
		{"T3", "forged tile opening", "A1", "cellcover", t3},
		{"T4", "omit flagged lot from epoch", "A2", "batch+contract", t4},
		{"T5", "reorder or skip log range", "A2", "batch+contract", t5},
		{"T6", "inject unregistered record", "A2", "batch+contract", t6},
		{"T7", "launder volume via compliant plot", "A3", "batch", t7},
		{"T8", "double-spend a harvest", "A3", "batch", t8},
		{"T9", "inflate mass-balance factor", "A3", "batch", t9},
		{"T10", "harvest from never-proved plot", "A3", "batch", t10},
	}
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	cw := csv.NewWriter(f)
	cw.Write([]string{"id", "attack", "goal", "layer", "variant", "detected"})
	for _, a := range attacks {
		for _, v := range variants {
			d := a.fn(v)
			log.Printf("%-4s %-36s %-12s detected=%v", a.id, a.name, v.Name, d)
			cw.Write([]string{a.id, a.name, a.goal, a.layer, v.Name, strconv.FormatBool(d)})
		}
	}
	// enforced by the settlement contract (contracts/test, same for every variant)
	for _, a := range [][3]string{{"T2", "stale map version", "testRejectStaleMap"}, {"T11", "replay old epoch", "testRejectGapOrOverlap"}, {"T12", "fork checkpoint below quorum", "testRejectWithoutQuorum"}} {
		for _, v := range variants {
			cw.Write([]string{a[0], a[1], "", "contract:" + a[2], v.Name, "see forge test"})
		}
	}
	cw.Flush()
}
