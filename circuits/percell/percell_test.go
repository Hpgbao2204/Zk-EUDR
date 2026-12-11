package percell

import (
	"math"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
)

// The per-cell circuit agrees with the cover on random plots.
func TestAgreesWithCover(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	p := Params{W: 12, H: 12, V: 6, D: 16, CoordBits: 16}
	for it := 0; it < 6; it++ {
		poly := make(geom.Poly, p.V)
		for k := range poly {
			poly[k] = geom.Pt{X: int64(rng.Intn(12*16-1) + 16*10), Y: int64(rng.Intn(12*16-1) + 16*20)}
		}
		// keep simple polygons only: sort by angle around the centre
		poly = star(poly)
		cov := geom.ComputeCover(poly, p.D)
		in := map[[2]int64]bool{}
		for r, row := range cov.Merged() {
			for _, iv := range row {
				for x := iv.Lo; x <= iv.Hi; x++ {
					in[[2]int64{x, cov.J0 + int64(r)}] = true
				}
			}
		}
		a := New(p)
		a.I0, a.J0 = 9, 19
		for k := range poly {
			a.X[k], a.Y[k] = poly[k].X, poly[k].Y
		}
		var k int
		for j := 0; j < p.H; j++ {
			for i := 0; i < p.W; i++ {
				f := rng.Intn(2)
				a.F[j*p.W+i] = f
				if f == 1 && in[[2]int64{int64(9 + i), int64(19 + j)}] {
					k++
				}
			}
		}
		a.K = k
		if err := test.IsSolved(New(p), a, ecc.BLS12_377.ScalarField()); err != nil {
			t.Fatalf("iter %d: %v", it, err)
		}
		a.K = k + 1
		if test.IsSolved(New(p), a, ecc.BLS12_377.ScalarField()) == nil {
			t.Fatal("wrong count accepted")
		}
	}
}

func star(p geom.Poly) geom.Poly {
	var cx, cy int64
	for _, q := range p {
		cx += q.X
		cy += q.Y
	}
	cx /= int64(len(p))
	cy /= int64(len(p))
	ang := func(q geom.Pt) float64 { return atan2(float64(q.Y-cy), float64(q.X-cx)) }
	for i := 1; i < len(p); i++ {
		for j := i; j > 0 && ang(p[j]) < ang(p[j-1]); j-- {
			p[j], p[j-1] = p[j-1], p[j]
		}
	}
	return p
}

var _ = frontend.Variable(nil)

func atan2(y, x float64) float64 { return math.Atan2(y, x) }
