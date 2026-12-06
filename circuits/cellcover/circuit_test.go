package cellcover

import (
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

func testParams() Params {
	return Params{D: 16, T: 16, NTX: 4, Vmax: 8, Hmax: 12, Kmax: 4, Cmax: 4, Pmax: 64, Rho: 24, DepthMap: 8, DepthReg: 4, CoordBits: 32}
}

func testWorld(t *testing.T, p Params, seed int64) (*mapc.Map, *p2.Tree) {
	rng := rand.New(rand.NewSource(seed))
	m := mapc.New(p.T, p.NTX, 4, 7)
	for i := 0; i < m.W(); i++ {
		for j := 0; j < m.H(); j++ {
			if rng.Intn(6) == 0 {
				m.SetF(int64(i), int64(j), true)
				if rng.Intn(3) == 0 {
					m.SetL(int64(i), int64(j), true)
				}
			}
		}
	}
	tr := m.Commit()
	if tr.Depth != p.DepthMap {
		t.Fatalf("depth %d", tr.Depth)
	}
	return m, tr
}

func registry(p Params, pl *Plot) *p2.Tree {
	cm := Commit(p, pl.Poly, pl.Salt)
	leaves := make([]fr.Element, 1<<p.DepthReg)
	for i := range leaves {
		leaves[i] = p2.E(int64(1000 + i))
	}
	leaves[pl.RegIdx] = RegLeaf(cm, pl.Pk, pl.Cap)
	return p2.NewTree(leaves, p.DepthReg)
}

var polys = []geom.Poly{
	{{40, 40}, {130, 50}, {150, 120}, {60, 150}},                                   // convex
	{{40, 40}, {100, 30}, {110, 100}, {130, 30}, {200, 60}, {170, 160}, {50, 140}}, // notch
	{{48, 48}, {128, 48}, {128, 128}, {48, 128}},                                   // vertices on cell corners
	{{250, 20}, {270, 25}, {300, 150}, {245, 160}},                                 // crosses tile border at x=256
}

func TestSolved(t *testing.T) {
	p := testParams()
	m, mt := testWorld(t, p, 3)
	for i, poly := range polys {
		for _, pol := range []geom.Policy{{Kappa: 0, KappaL: -1}, {Kappa: -1, KappaL: -1}, {Kappa: 3, KappaL: 1}} {
			pl := Plot{Poly: poly, Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
			reg := registry(p, &pl)
			res, err := Assign(p, pl, reg, m, mt, pol)
			if err != nil {
				t.Fatalf("poly %d: %v", i, err)
			}
			if err := test.IsSolved(New(p), res.Assignment, ecc.BLS12_377.ScalarField()); err != nil {
				t.Fatalf("poly %d pol %v: %v", i, pol, err)
			}
		}
	}
}

func TestWrongVerdictFails(t *testing.T) {
	p := testParams()
	m, mt := testWorld(t, p, 3)
	pl := Plot{Poly: polys[1], Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
	reg := registry(p, &pl)
	res, err := Assign(p, pl, reg, m, mt, geom.Policy{Kappa: 0, KappaL: -1})
	if err != nil {
		t.Fatal(err)
	}
	if res.Pass {
		t.Skip("plot passes; need a flagged plot")
	}
	res.Assignment.B = 1
	if test.IsSolved(New(p), res.Assignment, ecc.BLS12_377.ScalarField()) == nil {
		t.Fatal("false pass accepted")
	}
}

func TestDroppedRunFails(t *testing.T) {
	p := testParams()
	m, mt := testWorld(t, p, 3)
	pl := Plot{Poly: polys[0], Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
	reg := registry(p, &pl)
	res, err := Assign(p, pl, reg, m, mt, geom.Policy{Kappa: -1, KappaL: -1})
	if err != nil {
		t.Fatal(err)
	}
	// shrink the first run of row 3 by one cell: some clipped or inner cell is no longer covered
	a := res.Assignment
	a.RunA[3][0] = toI(a.RunA[3][0]) + 1
	if test.IsSolved(New(p), a, ecc.BLS12_377.ScalarField()) == nil {
		t.Fatal("under-covering run accepted")
	}
}

func toI(v interface{}) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	}
	panic("type")
}

func TestProveBothBackends(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	p := testParams()
	m, mt := testWorld(t, p, 3)
	pl := Plot{Poly: polys[1], Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
	reg := registry(p, &pl)
	res, err := Assign(p, pl, reg, m, mt, geom.Policy{Kappa: 0, KappaL: -1})
	if err != nil {
		t.Fatal(err)
	}
	assert := test.NewAssert(t)
	assert.ProverSucceeded(New(p), res.Assignment, test.WithCurves(ecc.BLS12_377), test.WithBackends(backend.GROTH16, backend.PLONK), test.NoFuzzing(), test.NoSerializationChecks())
}

// Dropping one (edge, row) pair from the list must be rejected.
func TestDroppedPairFails(t *testing.T) {
	p := testParams()
	m, mt := testWorld(t, p, 3)
	pl := Plot{Poly: polys[1], Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
	reg := registry(p, &pl)
	res, err := Assign(p, pl, reg, m, mt, geom.Policy{Kappa: -1, KappaL: -1})
	if err != nil {
		t.Fatal(err)
	}
	a := res.Assignment
	n := 0
	for n < p.Pmax && toI(a.PAct[n]) == 1 {
		n++
	}
	drop := n / 2
	for s := drop; s+1 < n; s++ {
		a.PE[s], a.PR[s], a.IotaLo[s], a.IotaHi[s], a.ClipS[s], a.ClipE[s] = a.PE[s+1], a.PR[s+1], a.IotaLo[s+1], a.IotaHi[s+1], a.ClipS[s+1], a.ClipE[s+1]
	}
	a.PAct[n-1], a.PE[n-1], a.PR[n-1] = 0, 0, 0
	if test.IsSolved(New(p), a, ecc.BLS12_377.ScalarField()) == nil {
		t.Fatal("pair list with a missing pair accepted")
	}
}
