// Command rq1 computes, for every plot of a prepared area, the exact CellCover
// verdict, the verdicts of the baseline encodings and the plot shape. It writes
// one CSV row per plot with an opaque index only (no registry code).
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"strconv"
	"sync"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
)

func main() {
	area := flag.String("area", "", "prepared area directory")
	name := flag.String("name", "", "area label (biome)")
	out := flag.String("out", "", "output CSV")
	limit := flag.Int("limit", 0, "max plots")
	flag.Parse()
	m, err := dataset.LoadMap(*area)
	if err != nil {
		log.Fatal(err)
	}
	plots, err := dataset.LoadPlots(*area, *limit)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Write([]string{"area", "idx", "ha", "v", "rows", "max_runs", "max_cross", "words", "sum_r", "cells", "class",
		"k", "kL", "vertex_k", "vertex_kL", "centroid_k", "centroid_kL", "bbox_k", "bbox_kL"})
	rows := make([][]string, len(plots))
	var wg sync.WaitGroup
	ch := make(chan int)
	for t := 0; t < runtime.NumCPU(); t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				pl := plots[i]
				D := int64(cellcover.AreaD)
				sh := geom.ShapeOf(pl.Poly, D, cellcover.AreaT)
				k, kL := geom.Count(geom.ComputeCover(pl.Poly, D), m)
				vk, vkL := geom.VertexCells(pl.Poly, D, m)
				ck, ckL := geom.CentroidCell(pl.Poly, D, m)
				bk, bkL := geom.BBoxCells(pl.Poly, D, m)
				it := func(v int64) string { return strconv.FormatInt(v, 10) }
				rows[i] = []string{*name, strconv.Itoa(pl.Index), fmt.Sprintf("%.3f", pl.Ha), strconv.Itoa(sh.V), strconv.Itoa(sh.Rows),
					strconv.Itoa(sh.MaxRuns), strconv.Itoa(sh.MaxCross), strconv.Itoa(sh.Words), strconv.Itoa(sh.SumR), it(sh.Cells),
					strconv.Itoa(cellcover.ClassFor(sh)), it(k), it(kL), it(vk), it(vkL), it(ck), it(ckL), it(bk), it(bkL)}
			}
		}()
	}
	for i := range plots {
		ch <- i
	}
	close(ch)
	wg.Wait()
	w.WriteAll(rows)
	w.Flush()
	log.Printf("%d plots written to %s", len(plots), *out)
}
