// Command fuzzcc stress-tests CellCover beyond the sampled-plot check of RQ1.
//
// Part A (geometry): for random and adversarial polygon families it compares
// the cover computed by the witness generator (geom.ComputeCover) with an
// independent oracle that does not use the boundary/inner-centre identity:
// a closed cell meets a simple polygon iff a cell corner lies in the closed
// polygon, a polygon vertex lies in the closed cell, or an edge of the polygon
// crosses an edge of the cell. All arithmetic is exact (math/big).
//
// Part B (circuit): for random plots in a small world it checks that the honest
// witness satisfies the CellCover relation and that each of ten targeted
// mutations of that witness is rejected.
//
// usage: go run ./cmd/fuzzcc -geo 100000 -circ 400 -out results/fuzz.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"math/big"
	"math/rand"
	"os"
	"sort"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// ---------------------------------------------------------------- oracle B

func cross(o, a, b geom.Pt) *big.Int { // (a-o) x (b-o)
	ax, ay := big.NewInt(a.X-o.X), big.NewInt(a.Y-o.Y)
	bx, by := big.NewInt(b.X-o.X), big.NewInt(b.Y-o.Y)
	return new(big.Int).Sub(new(big.Int).Mul(ax, by), new(big.Int).Mul(ay, bx))
}
func onSeg(a, b, q geom.Pt) bool {
	return cross(a, b, q).Sign() == 0 && min(a.X, b.X) <= q.X && q.X <= max(a.X, b.X) && min(a.Y, b.Y) <= q.Y && q.Y <= max(a.Y, b.Y)
}
func segsMeet(a, b, c, d geom.Pt) bool { // closed segments
	d1, d2 := cross(c, d, a).Sign(), cross(c, d, b).Sign()
	d3, d4 := cross(a, b, c).Sign(), cross(a, b, d).Sign()
	if d1*d2 < 0 && d3*d4 < 0 {
		return true
	}
	return onSeg(c, d, a) || onSeg(c, d, b) || onSeg(a, b, c) || onSeg(a, b, d)
}

// inClosed: q in the closed polygon (boundary or interior), crossing number on doubled coords
func inClosed(p geom.Poly, q geom.Pt) bool {
	in := false
	for k := range p {
		a, b := p.Edge(k)
		if onSeg(a, b, q) {
			return true
		}
		if (a.Y > q.Y) != (b.Y > q.Y) {
			// x of the edge at q.Y compared with q.X, exactly: sign of (x_int - q.X)
			num := cross(a, b, q) // >0 means q left of a->b
			if (b.Y > a.Y) == (num.Sign() > 0) {
				in = !in
			}
		}
	}
	return in
}
func oracleB(p geom.Poly, D int64) map[[2]int64]bool {
	minx, maxx, miny, maxy := p[0].X, p[0].X, p[0].Y, p[0].Y
	for _, q := range p {
		minx, maxx, miny, maxy = min(minx, q.X), max(maxx, q.X), min(miny, q.Y), max(maxy, q.Y)
	}
	fd := func(a int64) int64 {
		q := a / D
		if a%D != 0 && a < 0 {
			q--
		}
		return q
	}
	out := map[[2]int64]bool{}
	for j := fd(miny) - 1; j <= fd(maxy)+1; j++ {
		for i := fd(minx) - 1; i <= fd(maxx)+1; i++ {
			x0, y0, x1, y1 := i*D, j*D, (i+1)*D, (j+1)*D
			cs := []geom.Pt{{X: x0, Y: y0}, {X: x1, Y: y0}, {X: x1, Y: y1}, {X: x0, Y: y1}}
			hit := false
			for _, c := range cs {
				if inClosed(p, c) {
					hit = true
					break
				}
			}
			for k := 0; !hit && k < len(p); k++ {
				q := p[k]
				if x0 <= q.X && q.X <= x1 && y0 <= q.Y && q.Y <= y1 {
					hit = true
				}
			}
			for k := 0; !hit && k < len(p); k++ {
				a, b := p.Edge(k)
				for e := 0; e < 4 && !hit; e++ {
					if segsMeet(a, b, cs[e], cs[(e+1)%4]) {
						hit = true
					}
				}
			}
			if hit {
				out[[2]int64{i, j}] = true
			}
		}
	}
	return out
}

func simple(p geom.Poly) bool {
	n := len(p)
	if n < 3 {
		return false
	}
	for i := 0; i < n; i++ {
		if p[i] == p[(i+1)%n] {
			return false
		}
	}
	for i := 0; i < n; i++ {
		a, b := p.Edge(i)
		for j := i + 1; j < n; j++ {
			if j == i+1 || (i == 0 && j == n-1) {
				// adjacent: must only share the common vertex (no overlap)
				c, d := p.Edge(j)
				if cross(a, b, d).Sign() == 0 && cross(a, b, c).Sign() == 0 {
					// collinear adjacent edges folding back
					if (b.X-a.X)*(d.X-c.X)+(b.Y-a.Y)*(d.Y-c.Y) < 0 {
						return false
					}
				}
				continue
			}
			c, d := p.Edge(j)
			if segsMeet(a, b, c, d) {
				return false
			}
		}
	}
	// non-zero area
	var s big.Int
	for k := range p {
		a, b := p.Edge(k)
		s.Add(&s, cross(geom.Pt{}, a, b))
	}
	return s.Sign() != 0
}

// ---------------------------------------------------------------- families

func star(rng *rand.Rand, cx, cy int64, R float64, n int, spike float64) geom.Poly {
	p := make(geom.Poly, n)
	for i := 0; i < n; i++ {
		a := 2 * math.Pi * (float64(i) + 0.8*rng.Float64()) / float64(n)
		r := R * (0.3 + 0.7*rng.Float64())
		if spike > 0 && i%2 == 1 {
			r = R * spike
		}
		p[i] = geom.Pt{X: cx + int64(r*math.Cos(a)), Y: cy + int64(r*math.Sin(a))}
	}
	return p
}

type family struct {
	name string
	gen  func(rng *rand.Rand, D int64) geom.Poly
}

func families() []family {
	snap := func(v, g int64) int64 { return (v / g) * g }
	return []family{
		{"random star", func(r *rand.Rand, D int64) geom.Poly {
			return star(r, 50*D, 50*D, float64(D)*(1+r.Float64()*30), 3+r.Intn(30), 0)
		}},
		{"spikes", func(r *rand.Rand, D int64) geom.Poly {
			return star(r, 50*D, 50*D, float64(D)*(5+r.Float64()*25), 2*(3+r.Intn(12)), 0.05+0.1*r.Float64())
		}},
		{"thin sliver", func(r *rand.Rand, D int64) geom.Poly {
			x0, y0 := 50*D+r.Int63n(D), 50*D+r.Int63n(D)
			L := D * (3 + r.Int63n(40))
			a := r.Float64() * math.Pi
			w := 1 + r.Int63n(D/2)
			x1, y1 := x0+int64(float64(L)*math.Cos(a)), y0+int64(float64(L)*math.Sin(a))
			return geom.Poly{{X: x0, Y: y0}, {X: x1, Y: y1}, {X: x1 + w, Y: y1 + 1}}
		}},
		{"lattice-aligned", func(r *rand.Rand, D int64) geom.Poly {
			p := star(r, 50*D, 50*D, float64(D)*(2+r.Float64()*15), 3+r.Intn(12), 0)
			for i := range p {
				g := []int64{D, D / 2, D / 4}[r.Intn(3)]
				p[i] = geom.Pt{X: snap(p[i].X, g), Y: snap(p[i].Y, g)}
			}
			return p
		}},
		{"axis-parallel", func(r *rand.Rand, D int64) geom.Poly {
			// rectilinear staircase with edges on cell borders and centre lines
			x, y := 50*D, 50*D
			n := 2 + r.Intn(5)
			var up []geom.Pt
			for i := 0; i < n; i++ {
				dx := D/2*int64(1+r.Intn(6)) + int64(r.Intn(2))*0
				dy := D / 2 * int64(1+r.Intn(6))
				up = append(up, geom.Pt{X: x, Y: y}, geom.Pt{X: x + dx, Y: y})
				x += dx
				y += dy
			}
			up = append(up, geom.Pt{X: x, Y: y}, geom.Pt{X: 50 * D, Y: y})
			return up
		}},
		{"tiny or corner touch", func(r *rand.Rand, D int64) geom.Poly {
			cx, cy := 50*D, 50*D // a cell corner
			s := 1 + r.Int63n(D)
			switch r.Intn(3) {
			case 0: // triangle with one vertex exactly on the corner
				return geom.Poly{{X: cx, Y: cy}, {X: cx - s, Y: cy - 1 - r.Int63n(s)}, {X: cx - 1 - r.Int63n(s), Y: cy - s}}
			case 1: // tiny triangle inside one cell
				x, y := cx+1+r.Int63n(D-3), cy+1+r.Int63n(D-3)
				return geom.Poly{{X: x, Y: y}, {X: x + 1, Y: y}, {X: x, Y: y + 1}}
			default: // diamond touching four cells at the corner
				return geom.Poly{{X: cx - s, Y: cy}, {X: cx, Y: cy - s}, {X: cx + s, Y: cy}, {X: cx, Y: cy + s}}
			}
		}},
		{"near-collinear", func(r *rand.Rand, D int64) geom.Poly {
			n := 4 + r.Intn(10)
			L := D * (5 + r.Int63n(30))
			p := make(geom.Poly, 0, n+1)
			for i := 0; i < n; i++ {
				p = append(p, geom.Pt{X: 50*D + L*int64(i)/int64(n), Y: 50*D + int64(r.Intn(3))})
			}
			p = append(p, geom.Pt{X: 50*D + L/2, Y: 50*D + D*(1+r.Int63n(5))})
			return p
		}},
		{"large coordinates", func(r *rand.Rand, D int64) geom.Poly {
			off := int64(1) << (28 + r.Intn(3))
			p := star(r, 0, 0, float64(D)*(1+r.Float64()*20), 3+r.Intn(20), 0)
			for i := range p {
				p[i].X += off
				p[i].Y += off
			}
			return p
		}},
	}
}

type famRes struct {
	Family    string `json:"family"`
	Polys     int    `json:"polygons"`
	Skipped   int    `json:"skipped_nonsimple"`
	Cells     int64  `json:"cells"`
	Missing   int    `json:"missing"`
	Extra     int    `json:"extra"`
	AgreeOrcA bool   `json:"agree_with_oracle_a"`
}

func partA(n int, D int64, seed int64) []famRes {
	var out []famRes
	for fi, f := range families() {
		rng := rand.New(rand.NewSource(seed + int64(fi)))
		r := famRes{Family: f.name, AgreeOrcA: true}
		for r.Polys < n {
			p := f.gen(rng, D)
			if !simple(p) {
				r.Skipped++
				if r.Skipped > 50*n {
					log.Fatalf("%s: generator yields no simple polygons", f.name)
				}
				continue
			}
			r.Polys++
			c := geom.ComputeCover(p, D)
			got := map[[2]int64]bool{}
			for row, ivs := range c.Merged() {
				for _, iv := range ivs {
					for i := iv.Lo; i <= iv.Hi; i++ {
						got[[2]int64{i, c.J0 + int64(row)}] = true
					}
				}
			}
			want := oracleB(p, D)
			r.Cells += int64(len(want))
			for k := range want {
				if !got[k] {
					r.Missing++
					if r.Missing <= 3 {
						log.Printf("%s: missing %v in %v", f.name, k, p)
					}
				}
			}
			for k := range got {
				if !want[k] {
					r.Extra++
					if r.Extra <= 3 {
						log.Printf("%s: extra %v in %v", f.name, k, p)
					}
				}
			}
			if r.Polys%10 == 0 { // spot-check against the second oracle as well
				a := geom.OracleCover(p, D)
				if len(a) != len(want) {
					r.AgreeOrcA = false
				}
				for k := range a {
					if !want[k] {
						r.AgreeOrcA = false
					}
				}
			}
		}
		log.Printf("A %-22s %d polys %d cells missing %d extra %d (skipped %d)", f.name, r.Polys, r.Cells, r.Missing, r.Extra, r.Skipped)
		out = append(out, r)
	}
	return out
}

// ---------------------------------------------------------------- part B

func params() cellcover.Params {
	return cellcover.Params{D: 16, T: 16, NTX: 4, Vmax: 8, Hmax: 14, Kmax: 4, Cmax: 8, Pmax: 96, Rho: 40, DepthMap: 8, DepthReg: 4, CoordBits: 32}
}

func world(p cellcover.Params, seed int64) (*mapc.Map, *p2.Tree) {
	rng := rand.New(rand.NewSource(seed))
	m := mapc.New(p.T, p.NTX, 4, 7)
	for i := 0; i < m.W(); i++ {
		for j := 0; j < m.H(); j++ {
			if rng.Intn(6) == 0 {
				m.SetF(int64(i), int64(j), true)
				if rng.Intn(3) == 0 {
					m.SetL(int64(i), int64(j), true)
				}
			}
		}
	}
	return m, m.Commit()
}

func registry(p cellcover.Params, pl *cellcover.Plot) *p2.Tree {
	cm := cellcover.Commit(p, pl.Poly, pl.Salt)
	leaves := make([]fr.Element, 1<<p.DepthReg)
	for i := range leaves {
		leaves[i] = p2.E(int64(1000 + i))
	}
	leaves[pl.RegIdx] = cellcover.RegLeaf(cm, pl.Pk, pl.Cap)
	return p2.NewTree(leaves, p.DepthReg)
}

func toI(v frontend.Variable) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case uint64:
		return int64(x)
	case *big.Int:
		return x.Int64()
	case big.Int:
		return x.Int64()
	case fr.Element:
		var b big.Int
		x.BigInt(&b)
		return b.Int64()
	}
	panic(fmt.Sprintf("toI %T", v))
}

func clone(a *cellcover.Circuit) *cellcover.Circuit {
	c := *a
	cp1 := func(s []frontend.Variable) []frontend.Variable { return append([]frontend.Variable{}, s...) }
	cp2 := func(s [][]frontend.Variable) [][]frontend.Variable {
		o := make([][]frontend.Variable, len(s))
		for i := range s {
			o[i] = cp1(s[i])
		}
		return o
	}
	c.X, c.Y, c.RegPath, c.ERlo, c.ERhi = cp1(a.X), cp1(a.Y), cp1(a.RegPath), cp1(a.ERlo), cp1(a.ERhi)
	c.PE, c.PR, c.PAct, c.IotaLo, c.IotaHi, c.ClipS, c.ClipE = cp1(a.PE), cp1(a.PR), cp1(a.PAct), cp1(a.IotaLo), cp1(a.IotaHi), cp1(a.ClipS), cp1(a.ClipE)
	c.SN, c.SM, c.SAct, c.InnLo, c.InnHi, c.InnNE, c.InnS, c.InnE = cp2(a.SN), cp2(a.SM), cp2(a.SAct), cp2(a.InnLo), cp2(a.InnHi), cp2(a.InnNE), cp2(a.InnS), cp2(a.InnE)
	c.RunA, c.RunB, c.RunAct, c.RunTx, c.RunW = cp2(a.RunA), cp2(a.RunB), cp2(a.RunAct), cp2(a.RunTx), cp2(a.RunW)
	c.WAct, c.WTx, c.WTy, c.WY = cp1(a.WAct), cp1(a.WTx), cp1(a.WTy), cp1(a.WY)
	c.WF, c.WL, c.WPath = cp2(a.WF), cp2(a.WL), cp2(a.WPath)
	return &c
}

type mutation struct {
	name string
	// apply returns false when the mutation does not apply to this witness
	apply func(rng *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool
}

func activeRuns(a *cellcover.Circuit) [][2]int {
	var o [][2]int
	for r := range a.RunAct {
		for k := range a.RunAct[r] {
			if toI(a.RunAct[r][k]) == 1 {
				o = append(o, [2]int{r, k})
			}
		}
	}
	return o
}

func mutations() []mutation {
	return []mutation{
		{"flip verdict", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool { a.B = 1 - toI(a.B); return true }},
		{"shrink a run at its left end", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			rs := activeRuns(a)
			x := rs[r.Intn(len(rs))]
			a.RunA[x[0]][x[1]] = toI(a.RunA[x[0]][x[1]]) + 1
			return toI(a.RunA[x[0]][x[1]]) <= toI(a.RunB[x[0]][x[1]])
		}},
		{"shrink a run at its right end", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			rs := activeRuns(a)
			x := rs[r.Intn(len(rs))]
			a.RunB[x[0]][x[1]] = toI(a.RunB[x[0]][x[1]]) - 1
			return toI(a.RunA[x[0]][x[1]]) <= toI(a.RunB[x[0]][x[1]])
		}},
		{"deactivate a run", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			rs := activeRuns(a)
			x := rs[r.Intn(len(rs))]
			a.RunAct[x[0]][x[1]] = 0
			return true
		}},
		{"drop an edge-row pair", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			n := 0
			for n < len(a.PAct) && toI(a.PAct[n]) == 1 {
				n++
			}
			if n < 2 {
				return false
			}
			d := r.Intn(n)
			for s := d; s+1 < n; s++ {
				a.PE[s], a.PR[s], a.IotaLo[s], a.IotaHi[s], a.ClipS[s], a.ClipE[s] = a.PE[s+1], a.PR[s+1], a.IotaLo[s+1], a.IotaHi[s+1], a.ClipS[s+1], a.ClipE[s+1]
			}
			a.PAct[n-1], a.PE[n-1], a.PR[n-1] = 0, 0, 0
			return true
		}},
		{"narrow a clipped range", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			n := 0
			for n < len(a.PAct) && toI(a.PAct[n]) == 1 {
				n++
			}
			s := r.Intn(n)
			if toI(a.IotaHi[s]) > toI(a.IotaLo[s]) {
				a.IotaHi[s] = toI(a.IotaHi[s]) - 1
			} else {
				a.IotaLo[s] = toI(a.IotaLo[s]) + 1
			}
			return true
		}},
		{"move a sorted crossing", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			var cand [][2]int
			for row := range a.SAct {
				for k := range a.SAct[row] {
					if toI(a.SAct[row][k]) == 1 {
						cand = append(cand, [2]int{row, k})
					}
				}
			}
			if len(cand) == 0 {
				return false
			}
			x := cand[r.Intn(len(cand))]
			a.SN[x[0]][x[1]] = toI(a.SN[x[0]][x[1]]) + int64(p.D)*toI(a.SM[x[0]][x[1]])
			return true
		}},
		{"flip a forest bit in a row word", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			var cand []int
			for w := range a.WAct {
				if toI(a.WAct[w]) == 1 {
					cand = append(cand, w)
				}
			}
			w := cand[r.Intn(len(cand))]
			a.WF[w][0] = new(big.Int).Xor(new(big.Int).SetInt64(toI(a.WF[w][0])), big.NewInt(1<<uint(r.Intn(p.T))))
			return true
		}},
		{"tamper with the registry path", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			i := r.Intn(len(a.RegPath))
			a.RegPath[i] = p2.E(int64(r.Intn(1 << 30)))
			return true
		}},
		{"move a vertex", func(r *rand.Rand, a *cellcover.Circuit, p cellcover.Params) bool {
			i := r.Intn(int(toI(a.NV)))
			a.X[i] = toI(a.X[i]) + 1
			return true
		}},
	}
}

type mutRes struct {
	Mutation string `json:"mutation"`
	Tried    int    `json:"tried"`
	Accepted int    `json:"accepted"`
}

type circRes struct {
	Plots          int      `json:"plots"`
	HonestAccepted int      `json:"honest_accepted"`
	Mutations      []mutRes `json:"mutations"`
}

func partB(n int, seed int64) circRes {
	p := params()
	ms := mutations()
	res := circRes{Mutations: make([]mutRes, len(ms))}
	for i, m := range ms {
		res.Mutations[i].Mutation = m.name
	}
	rng := rand.New(rand.NewSource(seed))
	field := ecc.BLS12_377.ScalarField()
	for it := 0; res.Plots < n; it++ {
		m, mt := world(p, seed+int64(it%7))
		var poly geom.Poly
		if it%3 == 0 { // straddle the tile border at x = T*D
			poly = star(rng, int64(p.T)*p.D+int64(rng.Intn(40))-20, int64(60+rng.Intn(120)), float64(15+rng.Intn(50)), 3+rng.Intn(p.Vmax-2), 0)
		} else {
			poly = star(rng, int64(80+rng.Intn(800)), int64(60+rng.Intn(120)), float64(10+rng.Intn(60)), 3+rng.Intn(p.Vmax-2), 0)
		}
		if !simple(poly) {
			continue
		}
		ok := true
		for _, q := range poly {
			if q.X < p.D || q.Y < p.D || q.X >= int64(m.W()-1)*p.D || q.Y >= int64(m.H()-1)*p.D {
				ok = false
			}
		}
		if !ok {
			continue
		}
		pl := cellcover.Plot{Poly: poly, Salt: p2.E(int64(it)), Pk: p2.E(5), Cap: 10, RegIdx: it % 16}
		reg := registry(p, &pl)
		pol := geom.Policy{Kappa: int64(rng.Intn(4)), KappaL: -1}
		r0, err := cellcover.Assign(p, pl, reg, m, mt, pol)
		if err != nil {
			continue
		}
		res.Plots++
		if test.IsSolved(cellcover.New(p), r0.Assignment, field) == nil {
			res.HonestAccepted++
		} else {
			log.Printf("honest witness rejected: %v", poly)
		}
		for i, mu := range ms {
			a := clone(r0.Assignment)
			if !mu.apply(rng, a, p) {
				continue
			}
			res.Mutations[i].Tried++
			if test.IsSolved(cellcover.New(p), a, field) == nil {
				res.Mutations[i].Accepted++
				log.Printf("ACCEPTED mutation %q on %v", mu.name, poly)
			}
		}
		if res.Plots%50 == 0 {
			log.Printf("B %d plots", res.Plots)
		}
	}
	return res
}

func main() {
	geo := flag.Int("geo", 2000, "polygons per geometry family")
	circ := flag.Int("circ", 50, "plots for the circuit mutation test")
	seed := flag.Int64("seed", 1, "seed")
	out := flag.String("out", "", "write JSON summary here")
	D := flag.Int64("D", 1024, "lattice units per cell (geometry part)")
	flag.Parse()
	logger.Disable()
	t := time.Now()
	a := partA(*geo, *D, *seed)
	ta := time.Since(t).Seconds()
	t = time.Now()
	b := partB(*circ, *seed)
	tb := time.Since(t).Seconds()
	sort.SliceStable(a, func(i, j int) bool { return false })
	sum := map[string]any{"geometry": a, "circuit": b, "seconds_geometry": ta, "seconds_circuit": tb, "D": *D, "seed": *seed}
	js, _ := json.MarshalIndent(sum, "", " ")
	fmt.Println(string(js))
	if *out != "" {
		os.WriteFile(*out, js, 0o644)
	}
}
