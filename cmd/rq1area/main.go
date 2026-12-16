// Command rq1area measures the forest that plots touch, in three ways, for
// the plots flagged by the exact cover and for those that the vertex and
// centroid tests pass: (a) contact, every touched forest cell counted whole
// for every plot (the metric of the first submission); (b) union, every
// touched forest cell counted once across plots; (c) intersection, the exact
// area of plot ∩ forest cell, summed per plot and, per cell, the largest
// share of any plot (a lower bound of the union of the intersections). Cell
// areas use the latitude of each row. Output: one aggregate JSON line per
// area, no per-plot data.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"math"
	"os"
	"runtime"
	"sync"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
)

const cellsPerDeg = 12000

type pt struct{ x, y float64 }

// clip returns the area of polygon p inside the axis-aligned square [x0,x1]x[y0,y1]
// (Sutherland-Hodgman against a convex window keeps the area exact).
func clip(p []pt, x0, y0, x1, y1 float64) float64 {
	in := p
	for e := 0; e < 4; e++ {
		inside := func(q pt) bool {
			switch e {
			case 0:
				return q.x >= x0
			case 1:
				return q.x <= x1
			case 2:
				return q.y >= y0
			}
			return q.y <= y1
		}
		cut := func(a, b pt) pt {
			var t float64
			switch e {
			case 0:
				t = (x0 - a.x) / (b.x - a.x)
			case 1:
				t = (x1 - a.x) / (b.x - a.x)
			case 2:
				t = (y0 - a.y) / (b.y - a.y)
			default:
				t = (y1 - a.y) / (b.y - a.y)
			}
			return pt{a.x + t*(b.x-a.x), a.y + t*(b.y-a.y)}
		}
		var out []pt
		for i := range in {
			a, b := in[(i+len(in)-1)%len(in)], in[i]
			if inside(b) {
				if !inside(a) {
					out = append(out, cut(a, b))
				}
				out = append(out, b)
			} else if inside(a) {
				out = append(out, cut(a, b))
			}
		}
		in = out
		if len(in) == 0 {
			return 0
		}
	}
	var s float64
	for i := range in {
		a, b := in[i], in[(i+1)%len(in)]
		s += a.x*b.y - b.x*a.y
	}
	return math.Abs(s) / 2
}

type group struct {
	Plots     int     `json:"plots"`
	ContactHa float64 `json:"contact_ha"`
	UnionHa   float64 `json:"union_cells_ha"`
	FracSumHa float64 `json:"intersection_sum_ha"`
	FracMaxHa float64 `json:"intersection_union_lb_ha"`
	cells     map[[2]int64]float64
}

func main() {
	area := flag.String("area", "", "prepared area")
	name := flag.String("name", "", "label")
	lat0 := flag.Float64("lat0", 0, "latitude of the north edge (deg)")
	out := flag.String("out", "", "JSONL to append")
	flag.Parse()
	m, err := dataset.LoadMap(*area)
	if err != nil {
		log.Fatal(err)
	}
	plots, err := dataset.LoadPlots(*area, 0)
	if err != nil {
		log.Fatal(err)
	}
	D := int64(cellcover.AreaD)
	cellHa := func(j int64) float64 {
		lat := *lat0 - (float64(j)+0.5)/cellsPerDeg
		return (111320.0 / cellsPerDeg) * math.Cos(lat*math.Pi/180) * (110574.0 / cellsPerDeg) / 1e4
	}
	type res struct {
		k, vk, ck int64
		frac      map[[2]int64]float64 // forest cell -> share of the cell inside the plot
	}
	rs := make([]res, len(plots))
	var wg sync.WaitGroup
	ch := make(chan int)
	for t := 0; t < runtime.NumCPU(); t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				p := plots[i].Poly
				c := geom.ComputeCover(p, D)
				k, _ := geom.Count(c, m)
				vk, _ := geom.VertexCells(p, D, m)
				ck, _ := geom.CentroidCell(p, D, m)
				r := res{k: k, vk: vk, ck: ck}
				if k > 0 {
					r.frac = map[[2]int64]float64{}
					sup := map[[2]int64]bool{}
					for row, ivs := range c.Sup {
						for _, iv := range ivs {
							for x := iv.Lo; x <= iv.Hi; x++ {
								sup[[2]int64{x, c.J0 + int64(row)}] = true
							}
						}
					}
					fp := make([]pt, len(p))
					for v, q := range p {
						fp[v] = pt{float64(q.X), float64(q.Y)}
					}
					for row, ivs := range c.Merged() {
						j := c.J0 + int64(row)
						for _, iv := range ivs {
							for x := iv.Lo; x <= iv.Hi; x++ {
								if !m.F(x, j) {
									continue
								}
								f := 1.0
								if sup[[2]int64{x, j}] {
									f = clip(fp, float64(x*D), float64(j*D), float64((x+1)*D), float64((j+1)*D)) / float64(D*D)
								}
								r.frac[[2]int64{x, j}] = f
							}
						}
					}
				}
				rs[i] = r
			}
		}()
	}
	for i := range plots {
		ch <- i
	}
	close(ch)
	wg.Wait()
	gs := map[string]*group{"flagged": {cells: map[[2]int64]float64{}}, "vertex_pass": {cells: map[[2]int64]float64{}}, "centroid_pass": {cells: map[[2]int64]float64{}}}
	for _, r := range rs {
		if r.k == 0 {
			continue
		}
		in := []string{"flagged"}
		if r.vk == 0 {
			in = append(in, "vertex_pass")
		}
		if r.ck == 0 {
			in = append(in, "centroid_pass")
		}
		for _, g := range in {
			G := gs[g]
			G.Plots++
			for c, f := range r.frac {
				h := cellHa(c[1])
				G.ContactHa += h
				G.FracSumHa += f * h
				if f > G.cells[c] {
					G.cells[c] = f
				}
				if _, ok := G.cells[c]; !ok {
					G.cells[c] = f
				}
			}
		}
	}
	for _, G := range gs {
		for c, f := range G.cells {
			G.UnionHa += cellHa(c[1])
			G.FracMaxHa += f * cellHa(c[1])
		}
	}
	line, _ := json.Marshal(map[string]any{"area": *name, "lat0": *lat0, "plots": len(plots), "groups": gs})
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	f.Write(append(line, '\n'))
	f.Close()
	log.Printf("%s", line)
}
