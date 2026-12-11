// Package percell is the exact per-cell baseline of RQ1: a circuit that tests
// every cell of a W x H window against every edge of the polygon, with the
// same exact predicate as CellCover (a closed cell meets P iff an edge meets
// it or its centre is strictly inside P), and counts the forest cells that P
// meets. It omits the commitment, registry and map openings that CellCover
// also pays, so its size is a lower bound on an exact per-cell circuit.
package percell

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/rangecheck"
)

func init() { solver.RegisterHint(ltHint) }

func ltHint(_ *big.Int, in, out []*big.Int) error {
	if in[0].Cmp(in[1]) < 0 {
		out[0].SetUint64(1)
	} else {
		out[0].SetUint64(0)
	}
	return nil
}

// Params fixes the window and the vertex slots.
type Params struct {
	W, H, V   int
	D         int64
	CoordBits int
}

// Circuit is the per-cell relation.
type Circuit struct {
	P      Params `gnark:"-"`
	I0, J0 frontend.Variable
	X, Y   []frontend.Variable // V vertices, closed implicitly
	F      []frontend.Variable // W*H forest bits of the window, row major
	K      frontend.Variable   `gnark:",public"`
}

// New allocates the circuit shape.
func New(p Params) *Circuit {
	return &Circuit{P: p, X: make([]frontend.Variable, p.V), Y: make([]frontend.Variable, p.V), F: make([]frontend.Variable, p.W*p.H)}
}

type g struct {
	api frontend.API
	rc  frontend.Rangechecker
}

// lt returns 1 iff a < b, for |a - b| < 2^bits.
func (q g) lt(a, b frontend.Variable, bits int) frontend.Variable {
	r, err := q.api.Compiler().NewHint(ltHint, 1, a, b)
	if err != nil {
		panic(err)
	}
	c := r[0]
	q.api.AssertIsBoolean(c)
	q.rc.Check(q.api.Select(c, q.api.Sub(b, a, 1), q.api.Sub(a, b)), bits)
	return c
}

// Define tests every (cell, edge) pair. Signed quantities are shifted by
// 2^(B-1) so that comparisons work on non-negative values.
func (c *Circuit) Define(api frontend.API) error {
	p := c.P
	q := g{api, rangecheck.New(api)}
	CB := p.CoordBits
	PB := 2*CB + 4
	off := new(big.Int).Lsh(big.NewInt(1), uint(PB-1))
	for k := 0; k < p.V; k++ {
		q.rc.Check(c.X[k], CB)
		q.rc.Check(c.Y[k], CB)
	}
	type edge struct{ ax, ay, bx, by, xmin, xmax, ymin, ymax frontend.Variable }
	es := make([]edge, p.V)
	for k := 0; k < p.V; k++ {
		ax, ay := c.X[k], c.Y[k]
		bx, by := c.X[(k+1)%p.V], c.Y[(k+1)%p.V]
		sx := q.lt(bx, ax, CB)
		sy := q.lt(by, ay, CB)
		es[k] = edge{ax, ay, bx, by, api.Select(sx, bx, ax), api.Select(sx, ax, bx), api.Select(sy, by, ay), api.Select(sy, ay, by)}
	}
	count := frontend.Variable(0)
	for j := 0; j < p.H; j++ {
		for i := 0; i < p.W; i++ {
			x0 := api.Mul(api.Add(c.I0, i), p.D)
			y0 := api.Mul(api.Add(c.J0, j), p.D)
			x1, y1 := api.Add(x0, p.D), api.Add(y0, p.D)
			cx2, cy2 := api.Add(api.Mul(2, x0), p.D), api.Add(api.Mul(2, y0), p.D)
			none := frontend.Variable(1) // no edge meets the cell
			parity := frontend.Variable(0)
			for _, e := range es {
				// bounding boxes overlap
				ov := api.Mul(api.Sub(1, q.lt(x1, e.xmin, CB+1)), api.Sub(1, q.lt(e.xmax, x0, CB+1)),
					api.Sub(1, q.lt(y1, e.ymin, CB+1)), api.Sub(1, q.lt(e.ymax, y0, CB+1)))
				// the four corners are not strictly on one side of the line
				dx, dy := api.Sub(e.bx, e.ax), api.Sub(e.by, e.ay)
				pos, neg := frontend.Variable(1), frontend.Variable(1)
				for _, cr := range [][2]frontend.Variable{{x0, y0}, {x1, y0}, {x0, y1}, {x1, y1}} {
					s := api.Sub(api.Mul(dx, api.Sub(cr[1], e.ay)), api.Mul(dy, api.Sub(cr[0], e.ax)))
					sh := api.Add(s, off)
					pos = api.Mul(pos, q.lt(off, sh, PB))
					neg = api.Mul(neg, q.lt(sh, off, PB))
				}
				meet := api.Mul(ov, api.Sub(1, pos), api.Sub(1, neg))
				none = api.Mul(none, api.Sub(1, meet))
				// half-open crossing of the centre's leftward ray
				ya, yb := api.Mul(2, e.ay), api.Mul(2, e.by)
				ua := q.lt(cy2, api.Add(ya, 1), CB+2) // 2ay >= cy2  <=>  ay <= cy
				ub := q.lt(cy2, api.Add(yb, 1), CB+2)
				cross := api.Sub(api.Add(ua, ub), api.Mul(2, ua, ub)) // xor
				// crossing abscissa left of the centre: sign((bx-ax)(cy2-2ay) - (cx2-2ax)(by-ay)) vs sign(dy)
				s := api.Sub(api.Mul(dx, api.Sub(cy2, ya)), api.Mul(api.Sub(cx2, api.Mul(2, e.ax)), dy))
				sh := api.Add(s, off)
				sl := q.lt(sh, off, PB)
				dyNeg := q.lt(e.by, e.ay, CB)
				left := api.Add(sl, dyNeg, api.Mul(-2, sl, dyNeg)) // xor: crossing lies left
				hit := api.Mul(cross, left)
				parity = api.Sub(api.Add(parity, hit), api.Mul(2, parity, hit))
			}
			meets := api.Sub(1, api.Mul(none, api.Sub(1, parity)))
			f := c.F[j*p.W+i]
			api.AssertIsBoolean(f)
			count = api.Add(count, api.Mul(meets, f))
		}
	}
	api.AssertIsEqual(count, c.K)
	return nil
}
