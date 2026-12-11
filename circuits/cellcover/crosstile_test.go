package cellcover

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// Intervals that cross a tile border are covered by two consecutive runs, one
// per tile. TestCrossTile proves honest plots whose clipped edge ranges and
// inner intervals span the border between tile columns 0 and 1 (cell 16 of the
// test map, coordinate 256), and checks that the witness really uses runs s < e.
func TestCrossTile(t *testing.T) {
	p := testParams()
	m, mt := testWorld(t, p, 3)
	cases := []struct {
		name string
		poly geom.Poly
	}{
		// horizontal edges spanning cells 15..17
		{"horizontal edge", geom.Poly{{240, 100}, {280, 100}, {280, 140}, {240, 140}}},
		// wide plot: every row's inner interval crosses the border
		{"interior interval", geom.Poly{{200, 40}, {330, 40}, {330, 170}, {200, 170}}},
		// slanted edge that crosses the border inside one row
		{"slanted edge", geom.Poly{{230, 30}, {300, 44}, {290, 150}, {236, 120}}},
	}
	for _, tc := range cases {
		for _, pol := range []geom.Policy{{Kappa: 0, KappaL: -1}, {Kappa: -1, KappaL: -1}} {
			pl := Plot{Poly: tc.poly, Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
			reg := registry(p, &pl)
			res, err := Assign(p, pl, reg, m, mt, pol)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			a := res.Assignment
			spanEdge, spanInner := 0, 0
			for s := range a.ClipS {
				if toI(a.PAct[s]) == 1 && toI(a.ClipS[s]) < toI(a.ClipE[s]) {
					spanEdge++
				}
			}
			for r := range a.InnS {
				for u := range a.InnS[r] {
					if toI(a.SAct[r][2*u]) == 1 && toI(a.InnNE[r][u]) == 1 && toI(a.InnS[r][u]) < toI(a.InnE[r][u]) {
						spanInner++
					}
				}
			}
			if spanEdge+spanInner == 0 {
				t.Fatalf("%s: no interval spans two runs", tc.name)
			}
			if err := test.IsSolved(New(p), a, ecc.BLS12_377.ScalarField()); err != nil {
				t.Fatalf("%s pol %v: %v", tc.name, pol, err)
			}
			t.Logf("%s: %d edge ranges and %d inner intervals span two runs, pass=%v", tc.name, spanEdge, spanInner, res.Pass)
		}
	}
}

// A run sequence with a gap may not hold an interval: making the second run
// start one cell later must break the proof of a spanning interval.
func TestCrossTileGapFails(t *testing.T) {
	p := testParams()
	m, mt := testWorld(t, p, 3)
	pl := Plot{Poly: geom.Poly{{200, 40}, {330, 40}, {330, 170}, {200, 170}}, Salt: p2.E(99), Pk: p2.E(5), Cap: 10, RegIdx: 3}
	reg := registry(p, &pl)
	res, err := Assign(p, pl, reg, m, mt, geom.Policy{Kappa: -1, KappaL: -1})
	if err != nil {
		t.Fatal(err)
	}
	a := res.Assignment
	r := 5
	if toI(a.RunAct[r][1]) != 1 {
		t.Fatal("row 5 has one run")
	}
	a.RunA[r][1] = toI(a.RunA[r][1]) + 1
	if test.IsSolved(New(p), a, ecc.BLS12_377.ScalarField()) == nil {
		t.Fatal("gap between runs accepted")
	}
}
