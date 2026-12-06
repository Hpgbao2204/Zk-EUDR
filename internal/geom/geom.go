// Package geom is the exact reference implementation of CellCover.
//
// Coordinates are non-negative integers on a lattice in which one map cell
// is D units wide. Cell (i, j) is the closed square [iD,(i+1)D] x [jD,(j+1)D].
// All arithmetic is exact (math/big), so the results serve as ground truth.
package geom

import (
	"math/big"
	"sort"
)

// Pt is a lattice point.
type Pt struct{ X, Y int64 }

// Poly is a simple polygon given by its vertices in order, without repeating
// the first vertex at the end.
type Poly []Pt

// Interval is a closed range of cell columns [Lo, Hi].
type Interval struct{ Lo, Hi int64 }

// Rat is a rational N/M with M > 0.
type Rat struct{ N, M *big.Int }

func (r Rat) Cmp(o Rat) int {
	a := new(big.Int).Mul(r.N, o.M)
	b := new(big.Int).Mul(o.N, r.M)
	return a.Cmp(b)
}

// floorDiv returns floor(a/b) for b > 0.
func floorDiv(a, b *big.Int) *big.Int {
	q, m := new(big.Int).DivMod(a, b, new(big.Int))
	_ = m // DivMod is Euclidean; for b > 0 this is the floor.
	return q
}

// ceilDiv returns ceil(a/b) for b > 0.
func ceilDiv(a, b *big.Int) *big.Int {
	na := new(big.Int).Neg(a)
	return new(big.Int).Neg(floorDiv(na, b))
}

func bi(v int64) *big.Int { return big.NewInt(v) }

// Edge returns the k-th edge of p.
func (p Poly) Edge(k int) (Pt, Pt) { return p[k], p[(k+1)%len(p)] }

// RowRange returns the first row and the number of rows of the bounding box.
func (p Poly) RowRange(D int64) (j0, h int64) {
	ymin, ymax := p[0].Y, p[0].Y
	for _, q := range p {
		if q.Y < ymin {
			ymin = q.Y
		}
		if q.Y > ymax {
			ymax = q.Y
		}
	}
	j0 = ymin / D
	j1 := ymax / D
	return j0, j1 - j0 + 1
}

// Clip is the clipped x-range of edge k in row j and the cell columns it meets,
// following (14)-(15): iota- = ceil(xa/D)-1, iota+ = floor(xb/D).
type Clip struct {
	Edge, Row        int
	Xa, Xb           Rat
	IotaLo, IotaHi   int64
}

// Clips returns, for every edge and every row whose closed strip meets the
// edge, the clipped range and the cells it meets.
func Clips(p Poly, D int64) []Clip {
	var out []Clip
	for k := range p {
		a, b := p.Edge(k)
		if a.Y > b.Y {
			a, b = b, a
		}
		jlo := a.Y / D
		if a.Y%D == 0 && a.Y > 0 {
			jlo-- // closed strip of the row below also meets the edge
		}
		jhi := b.Y / D
		for j := jlo; j <= jhi; j++ {
			lo := max64(a.Y, j*D)
			hi := min64(b.Y, (j+1)*D)
			if lo > hi {
				continue
			}
			var xa, xb Rat
			if a.Y == b.Y {
				x0, x1 := min64(a.X, b.X), max64(a.X, b.X)
				xa, xb = Rat{bi(x0), bi(1)}, Rat{bi(x1), bi(1)}
			} else {
				dy := bi(b.Y - a.Y)
				dx := bi(b.X - a.X)
				at := func(y int64) Rat {
					n := new(big.Int).Mul(bi(a.X), dy)
					n.Add(n, new(big.Int).Mul(bi(y-a.Y), dx))
					return Rat{n, new(big.Int).Set(dy)}
				}
				xa, xb = at(lo), at(hi)
				if xa.Cmp(xb) > 0 {
					xa, xb = xb, xa
				}
			}
			dd := new(big.Int).Mul(xa.M, bi(D))
			il := new(big.Int).Sub(ceilDiv(xa.N, dd), bi(1)).Int64()
			dd = new(big.Int).Mul(xb.M, bi(D))
			ih := floorDiv(xb.N, dd).Int64()
			if il < 0 {
				il = 0
			}
			out = append(out, Clip{k, int(j), xa, xb, il, ih})
		}
	}
	return out
}

// Crossing is the abscissa N/M of edge k on the centre line of row j.
type Crossing struct {
	Edge int
	X    Rat
}

// Crossings returns, per row j in [j0, j0+h), the crossings of the centre line
// eta_j = (j+1/2)D under the half-open rule, sorted by abscissa.
// The abscissa is xi = (2 x0 dy + ((2j+1)D - 2 y0) dx) / (2 dy) with dy > 0.
func Crossings(p Poly, D int64, j0, h int64) [][]Crossing {
	rows := make([][]Crossing, h)
	for k := range p {
		a, b := p.Edge(k)
		if a.Y == b.Y {
			continue
		}
		if a.Y > b.Y {
			a, b = b, a
		}
		for r := int64(0); r < h; r++ {
			j := j0 + r
			e2 := (2*j + 1) * D
			if !(2*a.Y <= e2 && e2 < 2*b.Y) {
				continue
			}
			dy := b.Y - a.Y
			n := new(big.Int).Mul(bi(2*a.X), bi(dy))
			n.Add(n, new(big.Int).Mul(bi(e2-2*a.Y), bi(b.X-a.X)))
			rows[r] = append(rows[r], Crossing{k, Rat{n, bi(2 * dy)}})
		}
	}
	for r := range rows {
		sort.SliceStable(rows[r], func(i, j int) bool { return rows[r][i].X.Cmp(rows[r][j].X) < 0 })
	}
	return rows
}

// InnerRange returns the columns i with lo < (i+1/2)D < hi, and false if empty.
func InnerRange(lo, hi Rat, D int64) (Interval, bool) {
	// smallest i with (2i+1) D M > 2N  ->  i = floor((2N - D M)/(2 D M)) + 1
	two := bi(2)
	nLo := new(big.Int).Sub(new(big.Int).Mul(two, lo.N), new(big.Int).Mul(bi(D), lo.M))
	iLo := new(big.Int).Add(floorDiv(nLo, new(big.Int).Mul(bi(2*D), lo.M)), bi(1)).Int64()
	// largest i with (2i+1) D M < 2N  ->  i = ceil((2N - D M)/(2 D M)) - 1
	nHi := new(big.Int).Sub(new(big.Int).Mul(two, hi.N), new(big.Int).Mul(bi(D), hi.M))
	iHi := new(big.Int).Sub(ceilDiv(nHi, new(big.Int).Mul(bi(2*D), hi.M)), bi(1)).Int64()
	if iLo < 0 {
		iLo = 0
	}
	return Interval{iLo, iHi}, iLo <= iHi
}

// Cover holds the exact cover of a polygon row by row.
type Cover struct {
	J0, H int64
	Sup   [][]Interval // per row, clipped edge ranges (not merged)
	Inn   [][]Interval // per row, inner intervals
}

// ComputeCover returns Sup and Inn of p as row intervals.
func ComputeCover(p Poly, D int64) Cover {
	j0, h := p.RowRange(D)
	// clips may reach the row below j0 when a vertex lies on a row border
	if j0 > 0 {
		for _, q := range p {
			if q.Y == j0*D {
				j0--
				h++
				break
			}
		}
	}
	c := Cover{J0: j0, H: h, Sup: make([][]Interval, h), Inn: make([][]Interval, h)}
	for _, cl := range Clips(p, D) {
		r := int64(cl.Row) - j0
		c.Sup[r] = append(c.Sup[r], Interval{cl.IotaLo, cl.IotaHi})
	}
	cr := Crossings(p, D, j0, h)
	for r := range cr {
		for t := 0; t+1 < len(cr[r]); t += 2 {
			if iv, ok := InnerRange(cr[r][t].X, cr[r][t+1].X, D); ok {
				c.Inn[r] = append(c.Inn[r], iv)
			}
		}
	}
	return c
}

// Merged returns the union of Sup and Inn per row as sorted disjoint intervals.
func (c Cover) Merged() [][]Interval {
	out := make([][]Interval, c.H)
	for r := int64(0); r < c.H; r++ {
		all := append(append([]Interval{}, c.Sup[r]...), c.Inn[r]...)
		out[r] = mergeIntervals(all)
	}
	return out
}

// Cells returns the number of covered cells.
func (c Cover) Cells() int64 {
	var n int64
	for _, row := range c.Merged() {
		for _, iv := range row {
			n += iv.Hi - iv.Lo + 1
		}
	}
	return n
}

func mergeIntervals(iv []Interval) []Interval {
	if len(iv) == 0 {
		return nil
	}
	sort.Slice(iv, func(i, j int) bool { return iv[i].Lo < iv[j].Lo })
	out := []Interval{iv[0]}
	for _, x := range iv[1:] {
		last := &out[len(out)-1]
		if x.Lo <= last.Hi+1 {
			if x.Hi > last.Hi {
				last.Hi = x.Hi
			}
		} else {
			out = append(out, x)
		}
	}
	return out
}

// Runs splits the merged cover of each row at tile borders (tiles T cells
// wide). The circuit needs every run to lie inside one tile.
func (c Cover) Runs(T int64) [][]Interval {
	m := c.Merged()
	out := make([][]Interval, c.H)
	for r, row := range m {
		for _, iv := range row {
			lo := iv.Lo
			for lo <= iv.Hi {
				end := (lo/T+1)*T - 1
				if end > iv.Hi {
					end = iv.Hi
				}
				out[r] = append(out[r], Interval{lo, end})
				lo = end + 1
			}
		}
	}
	return out
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
