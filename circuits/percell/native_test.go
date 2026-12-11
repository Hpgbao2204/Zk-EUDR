package percell

import (
	"math/rand"
	"testing"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
)

func nativeMeets(poly geom.Poly, D, i, j int64) bool {
	x0, y0 := i*D, j*D
	x1, y1 := x0+D, y0+D
	cx2, cy2 := 2*x0+D, 2*y0+D
	none, parity := true, false
	n := len(poly)
	for k := 0; k < n; k++ {
		a, b := poly[k], poly[(k+1)%n]
		xmin, xmax := min(a.X, b.X), max(a.X, b.X)
		ymin, ymax := min(a.Y, b.Y), max(a.Y, b.Y)
		ov := !(x1 < xmin) && !(xmax < x0) && !(y1 < ymin) && !(ymax < y0)
		dx, dy := b.X-a.X, b.Y-a.Y
		pos, neg := true, true
		for _, c := range [][2]int64{{x0, y0}, {x1, y0}, {x0, y1}, {x1, y1}} {
			s := dx*(c[1]-a.Y) - dy*(c[0]-a.X)
			pos = pos && s > 0
			neg = neg && s < 0
		}
		if ov && !pos && !neg {
			none = false
		}
		ua := 2*a.Y >= cy2
		ub := 2*b.Y >= cy2
		cross := ua != ub
		s := dx*(cy2-2*a.Y) - (cx2-2*a.X)*dy
		left := (s < 0) != (b.Y < a.Y)
		if cross && left {
			parity = !parity
		}
	}
	return !none || parity
}

// TestNative checks the predicate of the circuit, run natively, against the
// cell-by-cell oracle.
func TestNative(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for it := 0; it < 50; it++ {
		poly := make(geom.Poly, 6)
		for k := range poly {
			poly[k] = geom.Pt{X: int64(rng.Intn(12*16-1) + 16*10), Y: int64(rng.Intn(12*16-1) + 16*20)}
		}
		poly = star(poly)
		want := geom.OracleCover(poly, 16)
		for i := int64(5); i < 30; i++ {
			for j := int64(15); j < 40; j++ {
				if nativeMeets(poly, 16, i, j) != want[[2]int64{i, j}] {
					t.Fatalf("it %d cell %d,%d native %v oracle %v poly %v", it, i, j, nativeMeets(poly, 16, i, j), want[[2]int64{i, j}], poly)
				}
			}
		}
	}
}
