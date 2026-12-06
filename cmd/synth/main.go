// Command synth writes a synthetic study area (random forest patches and
// star-shaped plots) in the prepared-area format, for tests and benchmarks
// that must not depend on registry data.
package main

import (
	"flag"
	"log"
	"math"
	"math/rand"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
)

func main() {
	out := flag.String("out", "data/areas/synth", "output dir")
	nty := flag.Int("nty", cellcover.AreaNTX, "tile rows (44 = a full 1x1 degree area)")
	n := flag.Int("n", 400, "plots")
	seed := flag.Int64("seed", 1, "seed")
	flag.Parse()
	rng := rand.New(rand.NewSource(*seed))
	m := mapc.New(cellcover.AreaT, cellcover.AreaNTX, *nty, 2020)
	// forest as random discs, loss as smaller discs inside forest
	for d := 0; d < m.W()*m.H()/4000; d++ {
		cx, cy, r := rng.Intn(m.W()), rng.Intn(m.H()), 5+rng.Intn(40)
		loss := rng.Intn(5) == 0
		for j := cy - r; j <= cy+r; j++ {
			for i := cx - r; i <= cx+r; i++ {
				if (i-cx)*(i-cx)+(j-cy)*(j-cy) <= r*r {
					m.SetF(int64(i), int64(j), true)
					if loss && (i-cx)*(i-cx)+(j-cy)*(j-cy) <= r*r/4 {
						m.SetL(int64(i), int64(j), true)
					}
				}
			}
		}
	}
	D := float64(cellcover.AreaD)
	var plots []dataset.Plot
	for len(plots) < *n {
		nv := 4 + rng.Intn(60)
		R := D * math.Exp(math.Log(3)+rng.Float64()*math.Log(30)) // 3..90 cells
		cx := R + 2*D + rng.Float64()*(float64(m.W())*D-2*R-4*D)
		cy := R + 2*D + rng.Float64()*(float64(m.H())*D-2*R-4*D)
		if cx <= R || cy <= R {
			continue
		}
		poly := make(geom.Poly, nv)
		for i := 0; i < nv; i++ {
			a := 2 * math.Pi * (float64(i) + 0.7*rng.Float64()) / float64(nv)
			r := R * (0.5 + 0.5*rng.Float64())
			poly[i] = geom.Pt{X: int64(cx + r*math.Cos(a)), Y: int64(cy + r*math.Sin(a))}
		}
		ha := 0.0
		for i := range poly {
			a, b := poly.Edge(i)
			ha += float64(a.X)*float64(b.Y) - float64(b.X)*float64(a.Y)
		}
		ha = math.Abs(ha) / 2 / (D * D) * 100 / 10000 // 10 m cells -> ha
		plots = append(plots, dataset.Plot{Index: len(plots), Poly: poly, Ha: ha})
	}
	if err := dataset.WriteArea(*out, m, plots); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %d plots, map %dx%d cells to %s", len(plots), m.W(), m.H(), *out)
}
