package geom

// Baseline predicate encodings used in prior work, as counts of forest cells.

func floorDiv64(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// VertexCells counts forest cells that contain a vertex (each cell once).
func VertexCells(p Poly, D int64, m Raster) (k, kL int64) {
	seen := map[[2]int64]bool{}
	for _, q := range p {
		c := [2]int64{floorDiv64(q.X, D), floorDiv64(q.Y, D)}
		if seen[c] {
			continue
		}
		seen[c] = true
		if m.F(c[0], c[1]) {
			k++
			if m.L(c[0], c[1]) {
				kL++
			}
		}
	}
	return
}

// CentroidCell tests the cell of the area centroid.
func CentroidCell(p Poly, D int64, m Raster) (k, kL int64) {
	var a2, cx6, cy6 float64
	for i := range p {
		a, b := p.Edge(i)
		cr := float64(a.X)*float64(b.Y) - float64(b.X)*float64(a.Y)
		a2 += cr
		cx6 += (float64(a.X) + float64(b.X)) * cr
		cy6 += (float64(a.Y) + float64(b.Y)) * cr
	}
	if a2 == 0 {
		return 0, 0
	}
	cx, cy := cx6/(3*a2), cy6/(3*a2)
	i, j := floorDiv64(int64(cx), D), floorDiv64(int64(cy), D)
	if m.F(i, j) {
		k = 1
		if m.L(i, j) {
			kL = 1
		}
	}
	return
}

// BBoxCells counts forest cells in the bounding box.
func BBoxCells(p Poly, D int64, m Raster) (k, kL int64) {
	x0, y0, x1, y1 := p[0].X, p[0].Y, p[0].X, p[0].Y
	for _, q := range p {
		x0, y0 = min64(x0, q.X), min64(y0, q.Y)
		x1, y1 = max64(x1, q.X), max64(y1, q.Y)
	}
	for j := floorDiv64(y0, D); j <= floorDiv64(y1, D); j++ {
		for i := floorDiv64(x0, D); i <= floorDiv64(x1, D); i++ {
			if m.F(i, j) {
				k++
				if m.L(i, j) {
					kL++
				}
			}
		}
	}
	return
}

// Shape summarises what a plot needs from a circuit size class.
type Shape struct {
	V, Rows, MaxRuns, MaxCross, Words int
	SumR                              int // number of (edge, row) pairs
	Cells                             int64
}

// ShapeOf computes the shape of p for tiles of T cells.
func ShapeOf(p Poly, D int64, T int64) Shape {
	c := ComputeCover(p, D)
	s := Shape{V: len(p), Rows: int(c.H) + 1, Cells: c.Cells()}
	words := map[[2]int64]bool{}
	for r, row := range c.Runs(T) {
		if len(row) > s.MaxRuns {
			s.MaxRuns = len(row)
		}
		for _, iv := range row {
			words[[2]int64{iv.Lo / T, c.J0 + int64(r)}] = true
		}
	}
	s.Words = len(words)
	for _, row := range Crossings(p, D, c.J0, c.H) {
		if len(row) > s.MaxCross {
			s.MaxCross = len(row)
		}
	}
	s.SumR = len(Clips(p, D))
	return s
}
