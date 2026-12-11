// Command ablsize compiles the full relations and the RQ3 ablations at the
// deployed parameters and reports their Groth16 constraint counts, so that the
// cost of each mechanism (log coverage, volume state, C2 rule, map tree) is
// measured on the same circuit shape.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
)

type row struct {
	Relation string  `json:"relation"`
	Variant  string  `json:"variant"`
	R1CS     int     `json:"r1cs"`
	CompileS float64 `json:"compile_s"`
}

func count(c frontend.Circuit) (int, float64) {
	t := time.Now()
	cs, err := frontend.Compile(ecc.BLS12_377.ScalarField(), r1cs.NewBuilder[constraint.U64], c)
	if err != nil {
		log.Fatal(err)
	}
	return cs.GetNbConstraints(), time.Since(t).Seconds()
}

func main() {
	b := flag.Int("b", 8, "records per batch leaf")
	cls := flag.Int("class", 2, "CellCover size class for the map-tree ablation")
	out := flag.String("out", "results/ablation_size.json", "output JSON")
	flag.Parse()
	var rows []row
	for _, v := range []struct {
		name string
		a    batch.Ablation
	}{{"full", batch.Ablation{}}, {"no_lcea", batch.Ablation{NoLCEA: true}}, {"no_state", batch.Ablation{NoState: true}}, {"no_c2", batch.Ablation{NoC2: true}}} {
		p := batch.Default(*b)
		p.Abl = v.a
		n, s := count(batch.New(p))
		rows = append(rows, row{"batch_leaf_B" + itoa(*b), v.name, n, s})
		log.Printf("batch %s: %d", v.name, n)
	}
	{
		p := batch.Default(*b)
		p.DS = 128
		n, s := count(batch.New(p))
		rows = append(rows, row{"batch_leaf_B" + itoa(*b), "state_depth_128", n, s})
		log.Printf("batch depth 128: %d", n)
	}
	for _, nm := range []bool{false, true} {
		p := cellcover.Classes[*cls]
		p.NoMapTree = nm
		n, s := count(cellcover.New(p))
		name := "full"
		if nm {
			name = "no_map_tree"
		}
		rows = append(rows, row{"cellcover_" + cellcover.Classes[*cls].Name(), name, n, s})
		log.Printf("cellcover %s: %d", name, n)
	}
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	e := json.NewEncoder(f)
	e.SetIndent("", " ")
	if err := e.Encode(rows); err != nil {
		log.Fatal(err)
	}
}

func itoa(i int) string { return string(rune('0'+i/10%10)) + string(rune('0'+i%10)) }
