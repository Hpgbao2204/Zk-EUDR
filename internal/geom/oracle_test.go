package geom

import (
	"math"
	"math/big"
	"math/rand"
	"testing"
)

// segMeetsBox: exact test whether segment ab meets the closed box [x0,x1]x[y0,y1].
func segMeetsBox(a, b Pt, x0, x1, y0, y1 int64) bool {
	// parametric clipping with rationals t in [0,1]
	tlo := big.NewRat(0, 1)
	thi := big.NewRat(1, 1)
	clip := func(p, q int64) bool { // p*t <= q
		if p == 0 {
			return q >= 0
		}
		r := big.NewRat(q, p)
		if p < 0 {
			if r.Cmp(thi) > 0 {
				return false
			}
			if r.Cmp(tlo) > 0 {
				tlo = r
			}
		} else {
			if r.Cmp(tlo) < 0 {
				return false
			}
			if r.Cmp(thi) < 0 {
				thi = r
			}
		}
		return true
	}
	dx, dy := b.X-a.X, b.Y-a.Y
	return clip(-dx, a.X-x0) && clip(dx, x1-a.X) && clip(-dy, a.Y-y0) && clip(dy, y1-a.Y) && tlo.Cmp(thi) <= 0
}

// strictlyInside: point (2cx/2, 2cy/2) given doubled coords, exact even-odd, false on boundary.
func strictlyInside(p Poly, cx2, cy2 int64) bool {
	in := false
	for k := range p {
		a, b := p.Edge(k)
		ax, ay, bx, by := 2*a.X, 2*a.Y, 2*b.X, 2*b.Y
		// on segment?
		cr := (bx-ax)*(cy2-ay) - (by-ay)*(cx2-ax)
		if cr == 0 && min64(ax, bx) <= cx2 && cx2 <= max64(ax, bx) && min64(ay, by) <= cy2 && cy2 <= max64(ay, by) {
			return false
		}
		if (ay <= cy2) != (by <= cy2) {
			// x of crossing > cx2 ?
			lhs := new(big.Int).Mul(big.NewInt(bx-ax), big.NewInt(cy2-ay))
			rhs := new(big.Int).Mul(big.NewInt(cx2-ax), big.NewInt(by-ay))
			if by-ay > 0 {
				if lhs.Cmp(rhs) > 0 {
					in = !in
				}
			} else if lhs.Cmp(rhs) < 0 {
				in = !in
			}
		}
	}
	return in
}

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
