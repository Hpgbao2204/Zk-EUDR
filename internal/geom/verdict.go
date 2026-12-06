package geom

// Raster answers whether a cell is forest (F) and lost after the cut-off (L).
type Raster interface {
	F(i, j int64) bool
	L(i, j int64) bool
}

// Count returns k = |Cov ∩ F| and kL = |Cov ∩ F ∩ L|.
func Count(c Cover, m Raster) (k, kL int64) {
	for r, row := range c.Merged() {
		j := c.J0 + int64(r)
		for _, iv := range row {
			for i := iv.Lo; i <= iv.Hi; i++ {
				if m.F(i, j) {
					k++
					if m.L(i, j) {
						kL++
					}
				}
			}
		}
	}
	return
}

// Policy holds the tolerances of the verdict (13). Negative means infinity.
type Policy struct{ Kappa, KappaL int64 }

// Pass applies (13).
func (p Policy) Pass(k, kL int64) bool {
	ok := p.Kappa < 0 || k <= p.Kappa
	okL := p.KappaL < 0 || kL <= p.KappaL
	return ok && okL
}
