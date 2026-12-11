package geom

import "math/big"

// The oracle decides C_ij ∩ P ≠ ∅ cell by cell from the definition, with
// arithmetic independent of the row sweep in geom.go: a closed cell meets a
// simple polygon P iff an edge of P meets the cell or the cell lies in the
// interior of P, in which case its centre is strictly inside P.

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

// OracleCover returns every cell of the bounding box of p, extended by one
// cell, that meets p. Cost is (cells of the box) x (edges): use on samples.
func OracleCover(p Poly, D int64) map[[2]int64]bool {
	minx, maxx, miny, maxy := p[0].X, p[0].X, p[0].Y, p[0].Y
	for _, q := range p {
		minx, maxx = min64(minx, q.X), max64(maxx, q.X)
		miny, maxy = min64(miny, q.Y), max64(maxy, q.Y)
	}
	fd := func(a int64) int64 { // floor(a/D)
		q := a / D
		if a%D != 0 && a < 0 {
			q--
		}
		return q
	}
	out := map[[2]int64]bool{}
	for j := fd(miny) - 1; j <= fd(maxy)+1; j++ {
		for i := fd(minx) - 1; i <= fd(maxx)+1; i++ {
			x0, y0 := i*D, j*D
			if strictlyInside(p, 2*x0+D, 2*y0+D) {
				out[[2]int64{i, j}] = true
				continue
			}
			for k := range p {
				a, b := p.Edge(k)
				if segMeetsBox(a, b, x0, x0+D, y0, y0+D) {
					out[[2]int64{i, j}] = true
					break
				}
			}
		}
	}
	return out
}
