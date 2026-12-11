package cellcover

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/poseidon2"
	"github.com/consensys/gnark/std/lookup/logderivlookup"
	"github.com/consensys/gnark/std/multicommit"
	perm "github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/rangecheck"
)

func init() { solver.RegisterHint(lessHint) }

// lessHint returns 1 if a < b as non-negative integers smaller than p/2.
func lessHint(_ *big.Int, in, out []*big.Int) error {
	if in[0].Cmp(in[1]) < 0 {
		out[0].SetUint64(1)
	} else {
		out[0].SetUint64(0)
	}
	return nil
}

// Circuit is R_cc for one size class.
type Circuit struct {
	P Params `gnark:"-"`

	// statement
	Cm   frontend.Variable `gnark:",public"`
	Nu   frontend.Variable `gnark:",public"`
	RMap frontend.Variable `gnark:",public"`
	RReg frontend.Variable `gnark:",public"`
	B    frontend.Variable `gnark:",public"`

	// polygon, commitment, registry, policy
	NV            frontend.Variable
	X, Y          []frontend.Variable
	Salt, Pk, Cap frontend.Variable
	RegIdx        frontend.Variable
	RegPath       []frontend.Variable
	MapVer        frontend.Variable
	Kappa, KappaL frontend.Variable
	J0            frontend.Variable

	// per edge: first and last row of the window it meets
	ERlo, ERhi []frontend.Variable
	// (edge, row) pair list: clipped cells and the runs that hold them
	PE, PR, PAct                 []frontend.Variable // [Pmax]
	IotaLo, IotaHi, ClipS, ClipE []frontend.Variable

	// per row: sorted crossings (N/M), and per pair the inner interval and its run
	SN, SM, SAct        [][]frontend.Variable // [Hmax][Cmax]
	InnLo, InnHi, InnNE [][]frontend.Variable // [Hmax][Cmax/2]
	InnS, InnE          [][]frontend.Variable

	// runs
	RunA, RunB, RunAct, RunTx, RunW [][]frontend.Variable // [Hmax][Kmax]

	// row words
	WAct, WTx, WTy, WY []frontend.Variable   // [Rho]
	WF, WL             [][]frontend.Variable // [Rho][limbs]
	WPath              [][]frontend.Variable // [Rho][DepthMap]
}

func mk(n int) []frontend.Variable { return make([]frontend.Variable, n) }
func mk2(a, b int) [][]frontend.Variable {
	o := make([][]frontend.Variable, a)
	for i := range o {
		o[i] = mk(b)
	}
	return o
}

// New allocates a circuit with the shapes of p.
func New(p Params) *Circuit {
	L := p.limbs()
	return &Circuit{P: p,
		X: mk(p.Vmax), Y: mk(p.Vmax), RegPath: mk(p.DepthReg),
		ERlo: mk(p.Vmax), ERhi: mk(p.Vmax), PE: mk(p.Pmax), PR: mk(p.Pmax), PAct: mk(p.Pmax),
		IotaLo: mk(p.Pmax), IotaHi: mk(p.Pmax), ClipS: mk(p.Pmax), ClipE: mk(p.Pmax),
		SN: mk2(p.Hmax, p.Cmax), SM: mk2(p.Hmax, p.Cmax), SAct: mk2(p.Hmax, p.Cmax),
		InnLo: mk2(p.Hmax, p.Cmax/2), InnHi: mk2(p.Hmax, p.Cmax/2), InnNE: mk2(p.Hmax, p.Cmax/2), InnS: mk2(p.Hmax, p.Cmax/2), InnE: mk2(p.Hmax, p.Cmax/2),
		RunA: mk2(p.Hmax, p.Kmax), RunB: mk2(p.Hmax, p.Kmax), RunAct: mk2(p.Hmax, p.Kmax), RunTx: mk2(p.Hmax, p.Kmax), RunW: mk2(p.Hmax, p.Kmax),
		WAct: mk(p.Rho), WTx: mk(p.Rho), WTy: mk(p.Rho), WY: mk(p.Rho),
		WF: mk2(p.Rho, L), WL: mk2(p.Rho, L), WPath: mk2(p.Rho, p.DepthMap),
	}
}

type gadgets struct {
	api frontend.API
	rc  frontend.Rangechecker
}

// lt returns 1 iff a < b, for values below 2^bits.
func (g gadgets) lt(a, b frontend.Variable, bits int) frontend.Variable {
	r, err := g.api.Compiler().NewHint(lessHint, 1, a, b)
	if err != nil {
		panic(err)
	}
	c := r[0]
	g.api.AssertIsBoolean(c)
	// c=1: b-a-1 >= 0 ; c=0: a-b >= 0
	d := g.api.Select(c, g.api.Sub(b, a, 1), g.api.Sub(a, b))
	g.rc.Check(d, bits)
	return c
}

func (g gadgets) geq0(v frontend.Variable, bits int) { g.rc.Check(v, bits) }

func (g gadgets) hash(xs ...frontend.Variable) frontend.Variable {
	h, err := poseidon2.New(g.api)
	if err != nil {
		panic(err)
	}
	h.Write(xs...)
	return h.Sum()
}

// merkle recomputes a root from leaf, index bits (LSB first) and path.
func (g gadgets) merkle(leaf frontend.Variable, idx frontend.Variable, path []frontend.Variable) frontend.Variable {
	pm, err := perm.NewPoseidon2(g.api)
	if err != nil {
		panic(err)
	}
	bitsIdx := g.api.ToBinary(idx, len(path))
	cur := leaf
	for d, s := range path {
		l := g.api.Select(bitsIdx[d], s, cur)
		r := g.api.Select(bitsIdx[d], cur, s)
		cur = pm.Compress(l, r)
	}
	return cur
}

func (c *Circuit) Define(api frontend.API) error {
	p := c.P
	g := gadgets{api, rangecheck.New(api)}
	CB := p.CoordBits
	D := p.D

	// ---- polygon slots: active prefix, closing edge
	g.geq0(api.Sub(c.NV, 3), 8)
	g.geq0(api.Sub(p.Vmax, c.NV), 8)
	act := mk(p.Vmax)
	last := mk(p.Vmax)
	act[0] = 1
	for k := 0; k < p.Vmax; k++ {
		last[k] = api.IsZero(api.Sub(k+1, c.NV))
		if k > 0 {
			act[k] = api.Sub(act[k-1], last[k-1])
		}
	}
	for k := 0; k < p.Vmax; k++ {
		// inactive slots are zero so that cm is unique
		api.AssertIsEqual(api.Mul(api.Sub(1, act[k]), c.X[k]), 0)
		api.AssertIsEqual(api.Mul(api.Sub(1, act[k]), c.Y[k]), 0)
		g.geq0(c.X[k], CB)
		g.geq0(c.Y[k], CB)
		// strict row window: every active vertex lies strictly inside it
		lo := api.Mul(act[k], api.Sub(c.Y[k], api.Mul(c.J0, D), 1))
		hi := api.Mul(act[k], api.Sub(api.Mul(api.Add(c.J0, p.Hmax), D), c.Y[k], 1))
		g.geq0(lo, CB)
		g.geq0(hi, CB)
	}

	// ---- commitment, registry, policy
	cmIn := []frontend.Variable{c.NV}
	for k := 0; k < p.Vmax; k++ {
		cmIn = append(cmIn, c.X[k], c.Y[k])
	}
	cmIn = append(cmIn, c.Salt)
	api.AssertIsEqual(g.hash(cmIn...), c.Cm)
	regLeaf := g.hash(c.Cm, c.Pk, c.Cap)
	api.AssertIsEqual(g.merkle(regLeaf, c.RegIdx, c.RegPath), c.RReg)
	api.AssertIsEqual(g.hash(c.MapVer, c.Kappa, c.KappaL), c.Nu)

	// ---- runs: sorted, disjoint, active prefix; lookup tables indexed by r*Kmax + k.
	// brk counts the gaps before a run, so runs s..e are contiguous iff brk[s] = brk[e].
	tA := logderivlookup.New(api)
	tB := logderivlookup.New(api)
	tAct := logderivlookup.New(api)
	tBrk := logderivlookup.New(api)
	for r := 0; r < p.Hmax; r++ {
		brk := frontend.Variable(0)
		for k := 0; k < p.Kmax; k++ {
			ra, rb, on := c.RunA[r][k], c.RunB[r][k], c.RunAct[r][k]
			api.AssertIsBoolean(on)
			g.geq0(ra, CB)
			g.geq0(rb, CB)
			g.geq0(api.Mul(on, api.Sub(rb, ra)), CB)
			if k+1 < p.Kmax {
				nx := c.RunAct[r][k+1]
				api.AssertIsEqual(api.Mul(nx, api.Sub(1, on)), 0)
				// next run starts after this one ends
				g.geq0(api.Mul(nx, api.Sub(c.RunA[r][k+1], rb, 1)), CB)
			}
			tA.Insert(ra)
			tB.Insert(rb)
			tAct.Insert(on)
			tBrk.Insert(brk)
			if k+1 < p.Kmax {
				adj := api.IsZero(api.Sub(c.RunA[r][k+1], rb, 1))
				brk = api.Add(brk, api.Sub(1, adj))
			}
		}
	}
	// contain asserts, when on=1, that [lo,hi] lies in the contiguous runs s..e of row r
	contain := func(on, r, s, e, lo, hi frontend.Variable) {
		g.geq0(s, p.kBits())
		g.geq0(e, p.kBits())
		qs := api.Add(api.Mul(r, p.Kmax), s)
		qe := api.Add(api.Mul(r, p.Kmax), e)
		a := tA.Lookup(qs)[0]
		b := tB.Lookup(qe)[0]
		as := tAct.Lookup(qs, qe)
		bk := tBrk.Lookup(qs, qe)
		api.AssertIsEqual(api.Mul(on, api.Sub(1, as[0])), 0)
		api.AssertIsEqual(api.Mul(on, api.Sub(1, as[1])), 0)
		api.AssertIsEqual(api.Mul(on, api.Sub(bk[0], bk[1])), 0)
		g.geq0(api.Mul(on, api.Sub(lo, a)), CB)
		g.geq0(api.Mul(on, api.Sub(b, hi)), CB)
	}

	// ---- edges: oriented endpoints and the rows each one meets
	type term struct{ on, n, m, r frontend.Variable }
	var crossTerms []term
	PB := 2*CB + 16 // bits of products
	tX0, tY0, tX1, tY1 := logderivlookup.New(api), logderivlookup.New(api), logderivlookup.New(api), logderivlookup.New(api)
	tRlo, tRhi := logderivlookup.New(api), logderivlookup.New(api)
	rlos, rhis := mk(p.Vmax), mk(p.Vmax)
	for k := 0; k < p.Vmax; k++ {
		xa, ya := c.X[k], c.Y[k]
		var xb, yb frontend.Variable
		if k+1 < p.Vmax {
			xb = api.Select(last[k], c.X[0], c.X[k+1])
			yb = api.Select(last[k], c.Y[0], c.Y[k+1])
		} else {
			xb, yb = c.X[0], c.Y[0]
		}
		sw := g.lt(yb, ya, CB) // orient so that y0 <= y1
		x0 := api.Select(sw, xb, xa)
		y0 := api.Select(sw, yb, ya)
		x1 := api.Select(sw, xa, xb)
		y1 := api.Select(sw, ya, yb)
		tX0.Insert(x0)
		tY0.Insert(y0)
		tX1.Insert(x1)
		tY1.Insert(y1)
		// rows of the window whose closed strip meets [y0, y1]:
		// rlo = ceil(y0/D) - 1 - J0, rhi = floor(y1/D) - J0
		rlo, rhi := c.ERlo[k], c.ERhi[k]
		on := act[k]
		g.geq0(rlo, 16)
		g.geq0(rhi, 16)
		g.geq0(api.Mul(on, api.Sub(api.Mul(api.Add(c.J0, rlo, 1), D), y0)), CB)    // (J0+rlo+1)D >= y0
		g.geq0(api.Mul(on, api.Sub(y0, api.Mul(api.Add(c.J0, rlo), D), 1)), CB)    // (J0+rlo)D < y0
		g.geq0(api.Mul(on, api.Sub(y1, api.Mul(api.Add(c.J0, rhi), D))), CB)       // (J0+rhi)D <= y1
		g.geq0(api.Mul(on, api.Sub(api.Mul(api.Add(c.J0, rhi, 1), D), y1, 1)), CB) // y1 < (J0+rhi+1)D
		tRlo.Insert(rlo)
		tRhi.Insert(rhi)
		rlos[k], rhis[k] = rlo, rhi
	}

	// ---- (edge, row) pairs: the list enumerates, in order, every row of every edge
	for s := 0; s < p.Pmax; s++ {
		on := c.PAct[s]
		api.AssertIsBoolean(on)
		e, r := c.PE[s], c.PR[s]
		g.geq0(e, 16)
		g.geq0(r, 16)
		if s == 0 {
			api.AssertIsEqual(on, 1)
			api.AssertIsEqual(e, 0)
			api.AssertIsEqual(r, rlos[0])
		}
		vals := []frontend.Variable{}
		for _, t := range []logderivlookup.Table{tX0, tY0, tX1, tY1, tRlo, tRhi} {
			vals = append(vals, t.Lookup(e)[0])
		}
		x0, y0, x1, y1, elo, ehi := vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]
		_ = elo
		if s+1 < p.Pmax {
			nx := c.PAct[s+1]
			api.AssertIsEqual(api.Mul(nx, api.Sub(1, on)), 0)
			e2, r2 := c.PE[s+1], c.PR[s+1]
			same := api.IsZero(api.Sub(e2, e))
			// same edge: next row; new edge: e+1, this edge ended, next starts at its first row
			api.AssertIsEqual(api.Mul(nx, same, api.Sub(r2, r, 1)), 0)
			api.AssertIsEqual(api.Mul(nx, api.Sub(1, same), api.Sub(e2, e, 1)), 0)
			api.AssertIsEqual(api.Mul(nx, api.Sub(1, same), api.Sub(r, ehi)), 0)
			api.AssertIsEqual(api.Mul(nx, api.Sub(1, same), api.Sub(r2, tRlo.Lookup(e2)[0])), 0)
			// the list ends at the last row of the last edge
			endHere := api.Mul(on, api.Sub(1, nx))
			api.AssertIsEqual(api.Mul(endHere, api.Sub(r, ehi)), 0)
			api.AssertIsEqual(api.Mul(endHere, api.Sub(e, c.NV, -1)), 0)
		} else {
			api.AssertIsEqual(api.Mul(on, api.Sub(r, ehi)), 0)
			api.AssertIsEqual(api.Mul(on, api.Sub(e, c.NV, -1)), 0)
		}
		dy := api.Sub(y1, y0)
		dx := api.Sub(x1, x0)
		horiz := api.IsZero(dy)
		dxNeg := g.lt(x1, x0, CB)
		xmin := api.Select(dxNeg, x1, x0)
		xmax := api.Select(dxNeg, x0, x1)
		beta := api.Select(horiz, 1, dy)
		jD := api.Mul(api.Add(c.J0, r), D)
		jD1 := api.Add(jD, D)
		lo := api.Select(g.lt(jD, y0, CB), y0, jD)
		hi := api.Select(g.lt(y1, jD1, CB), y1, jD1)
		g.geq0(api.Mul(on, api.Sub(hi, lo)), CB) // the strip meets the edge
		at := func(y frontend.Variable) frontend.Variable {
			return api.Add(api.Mul(x0, dy), api.Mul(api.Sub(y, y0), dx))
		}
		nLo, nHi := at(lo), at(hi)
		alphaA := api.Select(horiz, xmin, api.Select(dxNeg, nHi, nLo))
		alphaB := api.Select(horiz, xmax, api.Select(dxNeg, nLo, nHi))
		il, ih := c.IotaLo[s], c.IotaHi[s]
		g.geq0(il, CB)
		g.geq0(ih, CB)
		// (15): il*D*beta < alphaA <= (il+1)*D*beta and ih*D*beta <= alphaB < (ih+1)*D*beta
		g.geq0(api.Mul(on, api.Sub(alphaA, api.Mul(il, D, beta), 1)), PB)
		g.geq0(api.Mul(on, api.Sub(api.Mul(api.Add(il, 1), D, beta), alphaA)), PB)
		g.geq0(api.Mul(on, api.Sub(alphaB, api.Mul(ih, D, beta))), PB)
		g.geq0(api.Mul(on, api.Sub(api.Mul(api.Add(ih, 1), D, beta), alphaB, 1)), PB)
		contain(on, r, c.ClipS[s], c.ClipE[s], il, ih)
		// crossing of the centre line under the half-open rule: 2y0 <= e2 < 2y1
		e2 := api.Add(api.Mul(2, jD), D)
		below := g.lt(e2, api.Mul(2, y0), CB+2)
		above := g.lt(e2, api.Mul(2, y1), CB+2)
		cross := api.Mul(on, api.Sub(1, below), above)
		n := api.Add(api.Mul(2, x0, dy), api.Mul(api.Sub(e2, api.Mul(2, y0)), dx))
		crossTerms = append(crossTerms, term{cross, n, api.Mul(2, dy), r})
	}

	// ---- sorted crossing slots and inner intervals (16)
	var slotTerms []term
	for r := 0; r < p.Hmax; r++ {
		for t := 0; t < p.Cmax; t++ {
			api.AssertIsBoolean(c.SAct[r][t])
			g.geq0(c.SN[r][t], PB)
			g.geq0(c.SM[r][t], CB+2)
			slotTerms = append(slotTerms, term{c.SAct[r][t], c.SN[r][t], c.SM[r][t], r})
			if t+1 < p.Cmax {
				api.AssertIsEqual(api.Mul(c.SAct[r][t+1], api.Sub(1, c.SAct[r][t])), 0)
				lhs := api.Mul(c.SN[r][t], c.SM[r][t+1])
				rhs := api.Mul(c.SN[r][t+1], c.SM[r][t])
				g.geq0(api.Mul(c.SAct[r][t+1], api.Sub(rhs, lhs)), 2*PB)
			}
		}
		for u := 0; u < p.Cmax/2; u++ {
			on := c.SAct[r][2*u]
			api.AssertIsEqual(on, c.SAct[r][2*u+1])
			na, ma := c.SN[r][2*u], c.SM[r][2*u]
			nb, mb := c.SN[r][2*u+1], c.SM[r][2*u+1]
			lo, hi, ne := c.InnLo[r][u], c.InnHi[r][u], c.InnNE[r][u]
			api.AssertIsBoolean(ne)
			g.geq0(lo, CB)
			g.geq0(hi, CB)
			// lo: smallest i with (2i+1) D M > 2N
			g.geq0(api.Mul(on, api.Sub(api.Mul(api.Add(api.Mul(2, lo), 1), D, ma), api.Mul(2, na), 1)), 2*PB)
			g.geq0(api.Mul(on, api.Sub(api.Mul(2, na), api.Mul(api.Sub(api.Mul(2, lo), 1), D, ma))), 2*PB)
			// hi: largest i with (2i+1) D M < 2N
			g.geq0(api.Mul(on, api.Sub(api.Mul(2, nb), api.Mul(api.Add(api.Mul(2, hi), 1), D, mb), 1)), 2*PB)
			g.geq0(api.Mul(on, api.Sub(api.Mul(api.Add(api.Mul(2, hi), 3), D, mb), api.Mul(2, nb))), 2*PB)
			// ne=1 iff lo <= hi
			g.geq0(api.Mul(on, ne, api.Sub(hi, lo)), CB)
			g.geq0(api.Mul(on, api.Sub(1, ne), api.Sub(lo, hi, 1)), CB)
			contain(api.Mul(on, ne), r, c.InnS[r][u], c.InnE[r][u], lo, hi)
		}
	}
	// ---- row words: openings and prefix tables
	T := p.T
	tF := logderivlookup.New(api)
	tFL := logderivlookup.New(api)
	tCode := logderivlookup.New(api)
	for w := 0; w < p.Rho; w++ {
		api.AssertIsBoolean(c.WAct[w])
		leafIn := []frontend.Variable{c.WTx[w], c.WTy[w], c.WY[w], c.MapVer}
		leafIn = append(leafIn, c.WF[w]...)
		leafIn = append(leafIn, c.WL[w]...)
		leaf := g.hash(leafIn...)
		idx := api.Add(api.Mul(api.Add(api.Mul(c.WTy[w], p.NTX), c.WTx[w]), T), c.WY[w])
		g.geq0(c.WY[w], bitsFor(T-1))
		g.geq0(c.WTx[w], 24)
		g.geq0(c.WTy[w], 24)
		if !p.NoMapTree { // the ablation drops the opening, so its cost is the map tree's cost
			root := g.merkle(leaf, idx, c.WPath[w])
			api.AssertIsEqual(api.Mul(c.WAct[w], api.Sub(root, c.RMap)), 0)
		} else {
			_ = idx
		}
		var fb, lb []frontend.Variable
		for l := range c.WF[w] {
			n := 128
			if (l+1)*128 > T {
				n = T - l*128
			}
			fb = append(fb, api.ToBinary(c.WF[w][l], n)...)
			lb = append(lb, api.ToBinary(c.WL[w][l], n)...)
		}
		pf, pfl := frontend.Variable(0), frontend.Variable(0)
		tF.Insert(0)
		tFL.Insert(0)
		for u := 0; u < T; u++ {
			pf = api.Add(pf, fb[u])
			pfl = api.Add(pfl, api.Mul(fb[u], lb[u]))
			tF.Insert(pf)
			tFL.Insert(pfl)
		}
		code := api.Mul(c.WAct[w], api.Add(api.Mul(c.WTx[w], 1<<32), api.Mul(c.WTy[w], T), c.WY[w], 1))
		tCode.Insert(code)
	}

	// ---- forest count over runs (17)
	kF, kFL := frontend.Variable(0), frontend.Variable(0)
	for r := 0; r < p.Hmax; r++ {
		j := api.Add(c.J0, r)
		for k := 0; k < p.Kmax; k++ {
			on := c.RunAct[r][k]
			base := api.Mul(c.RunTx[r][k], T)
			ap := api.Mul(on, api.Sub(c.RunA[r][k], base))
			bp := api.Mul(on, api.Sub(c.RunB[r][k], base))
			g.geq0(ap, bitsFor(T-1))
			g.geq0(bp, bitsFor(T-1))
			g.geq0(api.Sub(bp, ap), bitsFor(T-1))
			g.geq0(c.RunW[r][k], p.wBits())
			got := tCode.Lookup(c.RunW[r][k])[0]
			api.AssertIsEqual(api.Mul(on, got), api.Mul(on, api.Add(api.Mul(c.RunTx[r][k], 1<<32), j, 1)))
			i0 := api.Add(api.Mul(c.RunW[r][k], T+1), ap)
			i1 := api.Add(api.Mul(c.RunW[r][k], T+1), bp, 1)
			v := tF.Lookup(i0, i1)
			vl := tFL.Lookup(i0, i1)
			kF = api.Add(kF, api.Mul(on, api.Sub(v[1], v[0])))
			kFL = api.Add(kFL, api.Mul(on, api.Sub(vl[1], vl[0])))
		}
	}

	// multiset equality between edge crossings and slots (log-derivative)
	var committed []frontend.Variable
	for r := 0; r < p.Hmax; r++ {
		committed = append(committed, c.SN[r]...)
		committed = append(committed, c.SM[r]...)
		committed = append(committed, c.SAct[r]...)
	}
	committed = append(committed, c.X...)
	committed = append(committed, c.Y...)
	committed = append(committed, c.J0)
	multicommit.WithCommitment(api, func(api frontend.API, gamma frontend.Variable) error {
		h, err := poseidon2.New(api)
		if err != nil {
			return err
		}
		h.Write(gamma)
		beta := h.Sum()
		beta2 := api.Mul(beta, beta)
		sum := func(ts []term) frontend.Variable {
			acc := frontend.Variable(0)
			for _, t := range ts {
				enc := api.Add(t.n, api.Mul(beta, t.m), api.Mul(beta2, t.r))
				acc = api.Add(acc, api.DivUnchecked(t.on, api.Sub(gamma, enc)))
			}
			return acc
		}
		api.AssertIsEqual(sum(crossTerms), sum(slotTerms))
		return nil
	}, committed...)

	// ---- verdict (13)
	g.geq0(c.Kappa, 41)
	g.geq0(c.KappaL, 41)
	over := g.lt(c.Kappa, kF, 41)
	overL := g.lt(c.KappaL, kFL, 41)
	pass := api.Mul(api.Sub(1, over), api.Sub(1, overL))
	api.AssertIsEqual(c.B, pass)
	return nil
}

func bitsFor(v int) int {
	n := 1
	for (1 << n) <= v {
		n++
	}
	return n
}
