package cellcover

import (
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// TestPreparedArea checks honest witnesses for real-size params on a prepared
// area given by ZK_AREA (e.g. one written by cmd/synth).
func TestPreparedArea(t *testing.T) {
	dir := os.Getenv("ZK_AREA")
	if dir == "" {
		t.Skip("ZK_AREA not set")
	}
	m, _ := dataset.LoadMap(dir)
	plots, _ := dataset.LoadPlots(dir, 0)
	mt := m.Commit()
	p := Classes[0]
	leaves := make([]fr.Element, 1<<p.DepthReg)
	reg := p2.NewTree(leaves, p.DepthReg)
	n := 0
	for _, pl := range plots {
		if ClassFor(geom.ShapeOf(pl.Poly, p.D, int64(p.T))) != 0 {
			continue
		}
		cp := Plot{Poly: pl.Poly, Salt: p2.E(1), Pk: p2.E(2), Cap: 3, RegIdx: 0}
		reg.Set(0, RegLeaf(Commit(p, pl.Poly, cp.Salt), cp.Pk, cp.Cap))
		res, err := Assign(p, cp, reg, m, mt, geom.Policy{Kappa: 0, KappaL: -1})
		if err != nil {
			t.Fatal(err)
		}
		if err := test.IsSolved(New(p), res.Assignment, ecc.BLS12_377.ScalarField()); err != nil {
			t.Fatalf("plot %d %v: %v", pl.Index, pl.Poly, err)
		}
		if n++; n == 5 {
			break
		}
	}
}
