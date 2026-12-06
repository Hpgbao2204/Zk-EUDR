// Command ccsize compiles R_cc for a list of size classes and prints constraint counts.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
)

func main() {
	v := flag.Int("v", 16, "vertex slots")
	h := flag.Int("h", 24, "row slots")
	k := flag.Int("k", 4, "runs per row")
	c := flag.Int("c", 4, "crossings per row")
	rho := flag.Int("rho", 24, "row words")
	pm := flag.Int("p", 64, "edge-row pairs")
	flag.Parse()
	p := cellcover.Params{D: 1024, T: 256, NTX: 44, Vmax: *v, Hmax: *h, Kmax: *k, Cmax: *c, Pmax: *pm, Rho: *rho, DepthMap: 19, DepthReg: 20, CoordBits: 32}
	for _, b := range []struct {
		name string
		bld  frontend.NewBuilder
	}{{"r1cs", r1cs.NewBuilder[constraint.U64]}, {"scs", scs.NewBuilder[constraint.U64]}} {
		t0 := time.Now()
		cs, err := frontend.Compile(ecc.BLS12_377.ScalarField(), b.bld, cellcover.New(p))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%s v=%d h=%d K=%d C=%d P=%d rho=%d constraints=%d compile=%.1fs\n", b.name, *v, *h, *k, *c, *pm, *rho, cs.GetNbConstraints(), time.Since(t0).Seconds())
	}
}
