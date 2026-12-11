// Command rq1check validates the cover of real plots. For every plot of a
// prepared area it records whether the cover crosses a tile border (so that a
// witness needs consecutive runs in two tiles), and for a random sample it
// compares the cover with the cell-by-cell oracle of internal/geom. It can
// also write the cover runs of every plot to a local file for the comparison
// with GDAL (scripts/rq1_gdal.py); that file is derived from the polygons and
// must stay on the evaluation host.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"log"
	"math/rand"
	"os"
	"runtime"
	"sync"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
)

type plotRes struct {
	cells   int64
	xtile   bool
	xedge   bool // some row interval that holds a clipped edge range crosses a border
	checked bool
	missing int
	extra   int
	runs    [][3]int64
}

func main() {
	area := flag.String("area", "", "prepared area directory")
	name := flag.String("name", "", "area label")
	sample := flag.Int("sample", 300, "plots compared with the oracle")
	maxCells := flag.Int64("maxcells", 200000, "skip oracle plots with more cover cells")
	seed := flag.Int64("seed", 1, "sample seed")
	out := flag.String("out", "", "aggregate JSON (append one line)")
	runsOut := flag.String("runs", "", "local JSONL of cover runs per plot (optional)")
	flag.Parse()
	plots, err := dataset.LoadPlots(*area, 0)
	if err != nil {
		log.Fatal(err)
	}
	D, T := int64(cellcover.AreaD), int64(cellcover.AreaT)
	rng := rand.New(rand.NewSource(*seed))
	pick := map[int]bool{}
	for _, i := range rng.Perm(len(plots)) {
		if len(pick) >= *sample {
			break
		}
		pick[i] = true
	}
	res := make([]plotRes, len(plots))
	var wg sync.WaitGroup
	ch := make(chan int)
	for t := 0; t < runtime.NumCPU(); t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				p := plots[i].Poly
				c := geom.ComputeCover(p, D)
				r := plotRes{cells: c.Cells()}
				got := map[[2]int64]bool{}
				for k, row := range c.Merged() {
					j := c.J0 + int64(k)
					for _, iv := range row {
						if iv.Lo/T != iv.Hi/T {
							r.xtile = true
						}
						r.runs = append(r.runs, [3]int64{j, iv.Lo, iv.Hi})
						if pick[i] && r.cells <= *maxCells {
							for x := iv.Lo; x <= iv.Hi; x++ {
								got[[2]int64{x, j}] = true
							}
						}
					}
				}
				for k, row := range c.Sup {
					for _, iv := range row {
						_ = k
						if iv.Lo/T != iv.Hi/T {
							r.xedge = true
						}
					}
				}
				if pick[i] && r.cells <= *maxCells {
					r.checked = true
					want := geom.OracleCover(p, D)
					for k := range want {
						if !got[k] {
							r.missing++
						}
					}
					for k := range got {
						if !want[k] {
							r.extra++
						}
					}
				}
				if *runsOut == "" {
					r.runs = nil
				}
				res[i] = r
			}
		}()
	}
	for i := range plots {
		ch <- i
	}
	close(ch)
	wg.Wait()

	agg := map[string]any{"area": *name, "plots": len(plots)}
	var xt, xe, chk, bad, miss, extra int
	var chkCells int64
	for _, r := range res {
		if r.xtile {
			xt++
		}
		if r.xedge {
			xe++
		}
		if r.checked {
			chk++
			chkCells += r.cells
			miss += r.missing
			extra += r.extra
			if r.missing+r.extra > 0 {
				bad++
			}
		}
	}
	agg["xtile_plots"] = xt
	agg["xtile_share"] = float64(xt) / float64(len(plots))
	agg["xtile_edge_plots"] = xe
	agg["oracle_plots"] = chk
	agg["oracle_cells"] = chkCells
	agg["oracle_mismatch_plots"] = bad
	agg["oracle_missing_cells"] = miss
	agg["oracle_extra_cells"] = extra
	b, _ := json.Marshal(agg)
	log.Printf("%s", b)
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			log.Fatal(err)
		}
		f.Write(append(b, '\n'))
		f.Close()
	}
	if *runsOut != "" {
		f, err := os.Create(*runsOut)
		if err != nil {
			log.Fatal(err)
		}
		w := bufio.NewWriter(f)
		for i, r := range res {
			b, _ := json.Marshal(map[string]any{"idx": plots[i].Index, "runs": r.runs})
			w.Write(append(b, '\n'))
		}
		w.Flush()
		f.Close()
	}
}
