package cellcover

import (
	"fmt"
	"math/big"
	"sort"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/frontend"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// Plot is everything a gateway holds about one plot.
type Plot struct {
	Poly   geom.Poly
	Salt   fr.Element
	Pk     fr.Element
	Cap    int64
	RegIdx int
}

// Commit returns cm = PH*(v, x_0, y_0, ..., salt) over Vmax slots.
func Commit(p Params, poly geom.Poly, salt fr.Element) fr.Element {
	xs := []fr.Element{p2.E(int64(len(poly)))}
	for k := 0; k < p.Vmax; k++ {
		if k < len(poly) {
			xs = append(xs, p2.E(poly[k].X), p2.E(poly[k].Y))
		} else {
			xs = append(xs, p2.E(0), p2.E(0))
		}
	}
	xs = append(xs, salt)
	return p2.Hash(xs...)
}

// RegLeaf is the registry leaf H(cm, pk, cap).
func RegLeaf(cm, pk fr.Element, cap int64) fr.Element { return p2.Hash(cm, pk, p2.E(cap)) }

// Nu binds the map version and the policy.
func Nu(ver int64, pol geom.Policy) fr.Element {
	return p2.Hash(p2.E(ver), p2.E(kap(pol.Kappa)), p2.E(kap(pol.KappaL)))
}

func kap(v int64) int64 {
	if v < 0 {
		return Infinity
	}
	return v
}

// Result is the assignment and what it proves.
type Result struct {
	Assignment        *Circuit
	Pass              bool
	K, KL             int64
	Rows, Runs, Words int
}

// ErrTooSmall reports that a plot does not fit the size class.
type ErrTooSmall struct {
	What       string
	Need, Have int
}

func (e ErrTooSmall) Error() string {
	return fmt.Sprintf("cellcover: %s needs %d, class has %d", e.What, e.Need, e.Have)
}

// Assign builds a full witness for plot pl.
func Assign(p Params, pl Plot, reg *p2.Tree, m *mapc.Map, mtree *p2.Tree, pol geom.Policy) (*Result, error) {
	poly := pl.Poly
	if len(poly) > p.Vmax {
		return nil, ErrTooSmall{"vertices", len(poly), p.Vmax}
	}
	if m.T != p.T || m.NTX != p.NTX {
		return nil, fmt.Errorf("cellcover: map tiling does not match params")
	}
	if mtree.Depth != p.DepthMap || reg.Depth != p.DepthReg {
		return nil, fmt.Errorf("cellcover: tree depths (map %d, registry %d) do not match params (%d, %d)", mtree.Depth, reg.Depth, p.DepthMap, p.DepthReg)
	}
	D := p.D
	ymin, ymax := poly[0].Y, poly[0].Y
	for _, q := range poly {
		if q.Y < ymin {
			ymin = q.Y
		}
		if q.Y > ymax {
			ymax = q.Y
		}
		if q.X <= D || q.Y <= D {
			return nil, fmt.Errorf("cellcover: coordinates must exceed D")
		}
	}
	J0 := (ymin - 1) / D
	if need := (ymax / D) - J0 + 1; ymax >= (J0+int64(p.Hmax))*D {
		return nil, ErrTooSmall{"rows", int(need), p.Hmax}
	}
	H := int64(p.Hmax)
	cov := geom.ComputeCover(poly, D)
	// re-index the cover on the window [J0, J0+Hmax)
	runs := make([][]geom.Interval, H)
	merged := cov.Merged()
	for r := range merged {
		w := cov.J0 + int64(r) - J0
		if w < 0 || w >= H {
			if len(merged[r]) > 0 {
				return nil, fmt.Errorf("cellcover: cover outside window")
			}
			continue
		}
		for _, iv := range merged[r] {
			lo := iv.Lo
			for lo <= iv.Hi {
				end := (lo/int64(p.T)+1)*int64(p.T) - 1
				if end > iv.Hi {
					end = iv.Hi
				}
				runs[w] = append(runs[w], geom.Interval{Lo: lo, Hi: end})
				lo = end + 1
			}
		}
		if len(runs[w]) > p.Kmax {
			return nil, ErrTooSmall{"runs per row", len(runs[w]), p.Kmax}
		}
	}
	find := func(w int64, x int64) int {
		for k, iv := range runs[w] {
			if iv.Lo <= x && x <= iv.Hi {
				return k
			}
		}
		panic(fmt.Sprintf("cellcover: cell %d of row %d not in a run", x, w))
	}

	c := New(p)
	zero := func(vs [][]frontend.Variable) {
		for i := range vs {
			for j := range vs[i] {
				vs[i][j] = 0
			}
		}
	}
	for _, vs := range [][][]frontend.Variable{c.SN, c.SM, c.SAct, c.InnLo, c.InnHi, c.InnNE, c.InnS, c.InnE, c.RunA, c.RunB, c.RunAct, c.RunTx, c.RunW, c.WF, c.WL, c.WPath} {
		zero(vs)
	}
	c.NV = len(poly)
	for k := 0; k < p.Vmax; k++ {
		if k < len(poly) {
			c.X[k], c.Y[k] = poly[k].X, poly[k].Y
		} else {
			c.X[k], c.Y[k] = 0, 0
		}
	}
	cm := Commit(p, poly, pl.Salt)
	c.Cm = cm
	c.Salt, c.Pk, c.Cap = pl.Salt, pl.Pk, pl.Cap
	c.RegIdx = pl.RegIdx
	for d, s := range reg.Path(pl.RegIdx) {
		c.RegPath[d] = s
	}
	c.RReg = reg.Root()
	c.MapVer = m.Ver
	c.Kappa, c.KappaL = kap(pol.Kappa), kap(pol.KappaL)
	c.Nu = Nu(m.Ver, pol)
	c.RMap = mtree.Root()
	c.J0 = J0

	// edges and the (edge, row) pair list
	for _, vs := range [][]frontend.Variable{c.ERlo, c.ERhi, c.PE, c.PR, c.PAct, c.IotaLo, c.IotaHi, c.ClipS, c.ClipE} {
		for i := range vs {
			vs[i] = 0
		}
	}
	clips := geom.Clips(poly, D)
	if len(clips) > p.Pmax {
		return nil, ErrTooSmall{"edge-row pairs", len(clips), p.Pmax}
	}
	first := map[int]bool{}
	for s, cl := range clips {
		w := int64(cl.Row) - J0
		if !first[cl.Edge] {
			first[cl.Edge] = true
			c.ERlo[cl.Edge] = w
		}
		c.ERhi[cl.Edge] = w
		c.PE[s], c.PR[s], c.PAct[s] = cl.Edge, w, 1
		c.IotaLo[s], c.IotaHi[s] = cl.IotaLo, cl.IotaHi
		c.ClipS[s] = find(w, cl.IotaLo)
		c.ClipE[s] = find(w, cl.IotaHi)
	}
	// crossings and inner intervals
	cr := geom.Crossings(poly, D, J0, H)
	for w := range cr {
		if len(cr[w]) > p.Cmax {
			return nil, ErrTooSmall{"crossings per row", len(cr[w]), p.Cmax}
		}
		for t, x := range cr[w] {
			c.SN[w][t] = new(big.Int).Set(x.X.N)
			c.SM[w][t] = new(big.Int).Set(x.X.M)
			c.SAct[w][t] = 1
		}
		for u := 0; 2*u+1 < len(cr[w]); u++ {
			iv, ok := geom.InnerRange(cr[w][2*u].X, cr[w][2*u+1].X, D)
			c.InnLo[w][u], c.InnHi[w][u] = iv.Lo, iv.Hi
			if iv.Lo < 0 {
				c.InnLo[w][u] = 0
			}
			if iv.Hi < 0 {
				c.InnHi[w][u] = 0
			}
			if ok {
				c.InnNE[w][u] = 1
				c.InnS[w][u] = find(int64(w), iv.Lo)
				c.InnE[w][u] = find(int64(w), iv.Hi)
			}
		}
	}
	// row words
	type wk struct{ tx, j int64 }
	slot := map[wk]int{}
	var order []wk
	nRuns := 0
	for w := int64(0); w < H; w++ {
		for k, iv := range runs[w] {
			nRuns++
			key := wk{iv.Lo / int64(p.T), J0 + w}
			if _, ok := slot[key]; !ok {
				slot[key] = len(order)
				order = append(order, key)
			}
			c.RunA[w][k], c.RunB[w][k], c.RunAct[w][k] = iv.Lo, iv.Hi, 1
			c.RunTx[w][k] = key.tx
			c.RunW[w][k] = slot[key]
		}
	}
	if len(order) > p.Rho {
		return nil, ErrTooSmall{"row words", len(order), p.Rho}
	}
	sort.SliceStable(order, func(i, j int) bool { return false })
	for s := 0; s < p.Rho; s++ {
		if s >= len(order) {
			c.WAct[s], c.WTx[s], c.WTy[s], c.WY[s] = 0, 0, 0, 0
			continue
		}
		key := order[s]
		tx, ty, y := int(key.tx), int(key.j)/p.T, int(key.j)%p.T
		c.WAct[s], c.WTx[s], c.WTy[s], c.WY[s] = 1, tx, ty, y
		for l, b := range m.Word(true, tx, ty, y) {
			c.WF[s][l] = b
		}
		for l, b := range m.Word(false, tx, ty, y) {
			c.WL[s][l] = b
		}
		for d, sib := range mtree.Path(m.LeafIndex(tx, ty, y)) {
			c.WPath[s][d] = sib
		}
	}
	k, kL := geom.Count(cov, m)
	pass := pol.Pass(k, kL)
	if pass {
		c.B = 1
	} else {
		c.B = 0
	}
	return &Result{Assignment: c, Pass: pass, K: k, KL: kL, Rows: int(cov.H), Runs: nRuns, Words: len(order)}, nil
}
