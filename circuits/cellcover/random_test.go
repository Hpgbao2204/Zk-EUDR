package cellcover

import (
	"math"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// Random star-shaped plots: the circuit accepts exactly the reference verdict.
func TestRandomPlots(t *testing.T) {
	p := testParams()
	p.Hmax, p.Kmax, p.Cmax, p.Rho, p.Pmax = 14, 4, 8, 40, 96
	m, mt := testWorld(t, p, 5)
	rng := rand.New(rand.NewSource(11))
	n := 0
	for it := 0; it < 60; it++ {
		nv := 3 + rng.Intn(p.Vmax-2)
		cx, cy := int64(100+rng.Intn(160)), int64(100+rng.Intn(80))
		R := float64(20 + rng.Intn(70))
		poly := make(geom.Poly, nv)
		for i := 0; i < nv; i++ {
			a := 2 * math.Pi * (float64(i) + 0.8*rng.Float64()) / float64(nv)
			r := R * (0.35 + 0.65*rng.Float64())
			x, y := cx+int64(r*math.Cos(a)), cy+int64(r*math.Sin(a))
			if rng.Intn(4) == 0 {
				x = x / p.D * p.D
			}
			if rng.Intn(4) == 0 {
				y = y / p.D * p.D
			}
			poly[i] = geom.Pt{X: x, Y: y}
		}
		pl := Plot{Poly: poly, Salt: p2.E(int64(it)), Pk: p2.E(5), Cap: 10, RegIdx: it % 16}
		reg := registry(p, &pl)
		pol := geom.Policy{Kappa: int64(rng.Intn(4)), KappaL: -1}
		res, err := Assign(p, pl, reg, m, mt, pol)
		if err != nil {
			if _, ok := err.(ErrTooSmall); ok {
				continue
			}
			t.Fatalf("it %d: %v", it, err)
		}
		n++
		if err := test.IsSolved(New(p), res.Assignment, ecc.BLS12_377.ScalarField()); err != nil {
			t.Fatalf("it %d: honest witness rejected: %v\npoly %v", it, err, poly)
		}
		res.Assignment.B = 1 - toI(res.Assignment.B)
		if test.IsSolved(New(p), res.Assignment, ecc.BLS12_377.ScalarField()) == nil {
			t.Fatalf("it %d: flipped verdict accepted", it)
		}
	}
	if n < 30 {
		t.Fatalf("only %d plots fit", n)
	}
}
