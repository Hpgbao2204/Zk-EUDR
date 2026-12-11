// Command percellsize compiles the exact per-cell baseline (circuits/percell)
// for several window and vertex sizes, fits
//
//	N(cells, V) = a*cells*V + b*cells + c*V + d
//
// by least squares, and writes the fit and the measured sizes as JSON. The
// fit gives a lower bound on the size of an exact per-cell circuit for a plot
// with `cells` cells in its window and V vertices.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/Hpgbao2204/zk-eudr/circuits/percell"
)

func main() {
	out := flag.String("out", "results/percell.json", "output JSON")
	flag.Parse()
	type row struct {
		W, H, V, Cells int
		R1CS           int
		CompileS       float64
	}
	var rows []row
	for _, s := range [][3]int{{6, 6, 4}, {6, 6, 8}, {8, 8, 8}, {8, 8, 16}, {12, 12, 8}, {12, 12, 16}, {16, 16, 8}} {
		p := percell.Params{W: s[0], H: s[1], V: s[2], D: 1024, CoordBits: 32}
		t0 := time.Now()
		cs, err := frontend.Compile(ecc.BLS12_377.ScalarField(), r1cs.NewBuilder, percell.New(p))
		if err != nil {
			log.Fatal(err)
		}
		r := row{s[0], s[1], s[2], s[0] * s[1], cs.GetNbConstraints(), time.Since(t0).Seconds()}
		log.Printf("%+v", r)
		rows = append(rows, r)
	}
	// least squares by the normal equations (4 unknowns)
	var M [4][5]float64
	for _, r := range rows {
		f := [4]float64{float64(r.Cells * r.V), float64(r.Cells), float64(r.V), 1}
		for i := 0; i < 4; i++ {
			for j := 0; j < 4; j++ {
				M[i][j] += f[i] * f[j]
			}
			M[i][4] += f[i] * float64(r.R1CS)
		}
	}
	for c := 0; c < 4; c++ {
		piv := c
		for r := c + 1; r < 4; r++ {
			if abs(M[r][c]) > abs(M[piv][c]) {
				piv = r
			}
		}
		M[c], M[piv] = M[piv], M[c]
		for r := 0; r < 4; r++ {
			if r != c {
				k := M[r][c] / M[c][c]
				for j := c; j < 5; j++ {
					M[r][j] -= k * M[c][j]
				}
			}
		}
	}
	x := [4]float64{}
	for i := range x {
		x[i] = M[i][4] / M[i][i]
	}
	fit := map[string]float64{"a_cell_edge": x[0], "b_cell": x[1], "c_vertex": x[2], "d": x[3]}
	log.Printf("fit %v", fit)
	b, _ := json.MarshalIndent(map[string]any{"rows": rows, "fit": fit, "curve": "BLS12-377", "backend": "Groth16 R1CS"}, "", " ")
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		log.Fatal(err)
	}
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}
