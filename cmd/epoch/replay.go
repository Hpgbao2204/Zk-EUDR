package main

import (
	"log"
	"strconv"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/Hpgbao2204/zk-eudr/circuits/agg"
	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/bench"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/keys"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// replay proves two consecutive epochs with real proofs across a map update and
// writes their calldata (replay1.json, replay2.json) for the Foundry replay test:
//
//	epoch 1 (map v1): plot A passes; harvest hA (pass); harvest hB of plot B,
//	                  which is not yet proved (flag)
//	map update to v2 (new nu and RMap)
//	epoch 2 (map v2): plot B proved (late, pass); harvest hA2 of plot A, not
//	                  re-proved under v2 (flag); lot from hA (pass); lot from hB
//	                  (flag: the verdict frozen at harvest survives the update)
//
// Expected flagged counts: 1 in epoch 1, 2 in epoch 2.
func replay() {
	if *calldir == "" {
		log.Fatal("replay needs -calldata")
	}
	bd, ad, wd := dirs()
	m, err := dataset.LoadMap(*area)
	must(err)
	all, err := dataset.LoadPlots(*area, 0)
	must(err)
	bp := batch.Default(*B)
	pol := geom.Policy{Kappa: -1, KappaL: 0} // loss policy, so that plots pass
	allowed := map[int]int{}
	for k, c := range cls() {
		allowed[c] = k
	}
	mt := m.Commit()
	// two plots of allowed classes that pass under the policy on both map versions
	var sel []gw
	coop, trader := batch.NewKey(), batch.NewKey()
	leaves := make([]blsfr.Element, 1<<bp.DR)
	for _, pl := range all {
		ci := cellcover.ClassFor(geom.ShapeOf(pl.Poly, cellcover.AreaD, cellcover.AreaT))
		if _, ok := allowed[ci]; !ok {
			continue
		}
		g := gw{cls: ci, plot: cellcover.Plot{Poly: pl.Poly, Salt: p2.E(int64(len(sel)) + 77), Pk: coop.PKH(), Cap: 1 << 40, RegIdx: len(sel)}}
		g.cm = cellcover.Commit(cellcover.Classes[ci], g.plot.Poly, g.plot.Salt)
		sel = append(sel, g)
		if len(sel) == 40 {
			break
		}
	}
	for i := range sel {
		leaves[i] = cellcover.RegLeaf(sel[i].cm, coop.PKH(), 1<<40)
	}
	tIdx := len(sel)
	leaves[tIdx] = p2.Hash(p2.E(0), trader.PKH(), p2.E(0))
	reg := p2.NewTree(leaves, bp.DR)
	pick := -1
	for i := range sel {
		res, err := cellcover.Assign(cellcover.Classes[sel[i].cls], sel[i].plot, reg, m, mt, pol)
		must(err)
		if res.Pass {
			if pick < 0 {
				pick = i
				continue
			}
			sel = []gw{sel[pick], sel[i]}
			break
		}
	}
	if len(sel) != 2 {
		log.Fatal("replay: fewer than two passing plots in the allowed classes")
	}
	A, Bp := &sel[0], &sel[1]
	popt := stdgroth16.GetNativeProverOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField())
	gwProve := func(g *gw) {
		ck, err := keys.LoadGroth16(classDir(g.cls), ecc.BLS12_377, true)
		must(err)
		res, err := cellcover.Assign(cellcover.Classes[g.cls], g.plot, reg, m, m.Commit(), pol)
		must(err)
		g.b = map[bool]int64{true: 1, false: 0}[res.Pass]
		w, err := frontend.NewWitness(res.Assignment, ecc.BLS12_377.ScalarField())
		must(err)
		t := time.Now()
		pr, err := groth16.Prove(ck.CS, ck.PK, w, popt)
		must(err)
		pub, _ := w.Public()
		g.pr = agg.Proof{Proof: pr, Public: pub}
		row("gateway-"+cellcover.Classes[g.cls].Name(), ck.CS.GetNbConstraints(), bench.Ms(t), strconv.FormatInt(g.b, 10))
	}
	harvest := func(g *gw, nu blsfr.Element, n int64) *batch.Record {
		r := &batch.Record{Kind: batch.KindHarvest, Cm: g.cm, W: 800, Season: 2026, Cap: 1 << 40, Signer: coop, RegIdx: g.plot.RegIdx, Nonce: p2.E(n)}
		r.Sig = coop.Sign(bp.Hash(r, nu))
		return r
	}
	lot := func(h *batch.Record, nu blsfr.Element, dds int64) *batch.Record {
		r := &batch.Record{Kind: batch.KindLot, Dds: p2.E(dds), In: []batch.Input{{Nf: bp.Nf(h), Q: 400, Gamma: 3}}, QLot: 100, Ts: []int64{1, 2, 3}, Signer: trader, RegIdx: tIdx}
		r.Sig = trader.Sign(bp.Hash(r, nu))
		return r
	}

	// epoch 1 under map v1
	nu1 := cellcover.Nu(m.Ver, pol)
	st := batch.NewState(bp, nu1, mt.Root(), reg)
	gwProve(A)
	hA, hB := harvest(A, nu1, 1), harvest(Bp, nu1, 2)
	recs := []*batch.Record{{Kind: batch.KindPlot, Cm: A.cm, B: A.b}, hA, hB}
	epochFile = "replay1.json"
	bk, err := keys.LoadGroth16(bd, ecc.BLS12_377, true)
	must(err)
	proveEpoch(st, bk, recs, map[int]agg.CC{0: {Proof: A.pr, Class: allowed[A.cls]}}, ad, wd)
	s := st.Snap()
	log.Printf("replay epoch 1: records=%d flagged=%d (expect 3, 1)", s.Cnt, s.Fl)

	// map update: new version, new nu and root
	m.Ver++
	mt2 := m.Commit()
	nu2 := cellcover.Nu(m.Ver, pol)
	st.Nu, st.Rmap = nu2, mt2.Root()
	gwProve(Bp)
	hA2 := harvest(A, nu2, 3)
	recs = []*batch.Record{{Kind: batch.KindPlot, Cm: Bp.cm, B: Bp.b}, hA2, lot(hA, nu2, 501), lot(hB, nu2, 502)}
	epochFile = "replay2.json"
	bk, err = keys.LoadGroth16(bd, ecc.BLS12_377, true)
	must(err)
	proveEpoch(st, bk, recs, map[int]agg.CC{0: {Proof: Bp.pr, Class: allowed[Bp.cls]}}, ad, wd)
	s2 := st.Snap()
	log.Printf("replay epoch 2: records=%d flagged=%d (expect 4, 2)", s2.Cnt-s.Cnt, s2.Fl-s.Fl)
	if s.Fl != 1 || s2.Fl-s.Fl != 2 {
		log.Fatal("replay: unexpected flagged counts")
	}
}
