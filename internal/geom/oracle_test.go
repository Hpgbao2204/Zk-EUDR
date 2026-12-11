package geom

import (
	"math"
	"math/rand"
	"testing"
)

func randomPoly(rng *rand.Rand, D int64, cx, cy int64, R float64, n int, snap bool) Poly {
	p := make(Poly, n)
	angles := make([]float64, n)
	for i := range angles {
		angles[i] = 2 * math.Pi * (float64(i) + 0.8*rng.Float64()) / float64(n)
	}
	for i := 0; i < n; i++ {
		r := R * (0.3 + 0.7*rng.Float64())
		x := cx + int64(r*math.Cos(angles[i]))
		y := cy + int64(r*math.Sin(angles[i]))
		if snap && rng.Intn(3) == 0 {
			x = (x / D) * D
		}
		if snap && rng.Intn(3) == 0 {
			y = (y / D) * D
		}
		p[i] = Pt{x, y}
	}
	return p
}

func TestCoverAgainstOracle(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	D := int64(16)
	for it := 0; it < 400; it++ {
		n := 3 + rng.Intn(12)
		p := randomPoly(rng, D, 400, 400, float64(20+rng.Intn(200)), n, it%2 == 0)
		c := ComputeCover(p, D)
		got := map[[2]int64]bool{}
		for r, row := range c.Merged() {
			for _, iv := range row {
				for i := iv.Lo; i <= iv.Hi; i++ {
					got[[2]int64{i, c.J0 + int64(r)}] = true
				}
			}
		}
		want := map[[2]int64]bool{}
		for i := int64(0); i < 60; i++ {
			for j := int64(0); j < 60; j++ {
				x0, y0 := i*D, j*D
				meets := false
				for k := range p {
					a, b := p.Edge(k)
					if segMeetsBox(a, b, x0, x0+D, y0, y0+D) {
						meets = true
						break
					}
				}
				if meets || strictlyInside(p, 2*x0+D, 2*y0+D) {
					want[[2]int64{i, j}] = true
				}
			}
		}
		for k := range want {
			if !got[k] {
				t.Fatalf("iter %d: cell %v missing from cover; poly %v", it, k, p)
			}
		}
		for k := range got {
			if !want[k] {
				t.Fatalf("iter %d: cell %v extra in cover; poly %v", it, k, p)
			}
		}
	}
}
