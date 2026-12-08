// Command provebench measures the CellCover prover of an edge gateway.
//
//	setup   compile a size class and write ccs/pk/vk (run once on the laptop)
//	witness build witnesses for the plots of an area that fall in the class
//	prove   load ccs/pk and the witnesses only, prove and verify each one,
//	        report time per proof and the peak RSS of the process
//
// Splitting witness from prove keeps the map and registry out of the memory
// measured in a device container: a gateway holds only its own plots.
package main

import (
	"bufio"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test/unsafekzg"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/bench"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

var curve = ecc.BLS12_377

func main() {
	mode := flag.String("mode", "", "setup | witness | prove")
	ci := flag.Int("class", 0, "size class index")
	be := flag.String("backend", "groth16", "groth16 | plonk")
	keys := flag.String("keys", "keys", "key directory")
	area := flag.String("area", "", "prepared area (witness mode)")
	wdir := flag.String("wit", "", "witness directory (default keys/<class>/wit-<area>)")
	n := flag.Int("n", 20, "plots per class")
	kappa := flag.Int64("kappa", 0, "forest cell tolerance (-1 = none)")
	kappaL := flag.Int64("kappaL", -1, "loss cell tolerance (-1 = none)")
	label := flag.String("label", "D1", "device label for the CSV")
	out := flag.String("out", "", "append results to this CSV")
	flag.Parse()
	if *ci < 0 || *ci >= len(cellcover.Classes) {
		log.Fatalf("class %d out of range", *ci)
	}
	p := cellcover.Classes[*ci]
	kd := filepath.Join(*keys, p.Name())
	if *wdir == "" {
		*wdir = filepath.Join(kd, "wit-"+filepath.Base(*area))
	}
	switch *mode {
	case "setup":
		// skip only when the whole key set is there (an interrupted setup leaves pk without vk)
		_, e1 := os.Stat(filepath.Join(kd, *be+".pk"))
		_, e2 := os.Stat(filepath.Join(kd, *be+".vk"))
		if e1 == nil && e2 == nil {
			log.Printf("%s %s: keys exist, skipping setup", p.Name(), *be)
			return
		}
		setup(p, kd, *be, *label, *out)
	case "witness":
		wit(p, *ci, *area, *wdir, *n, geom.Policy{Kappa: *kappa, KappaL: *kappaL})
	case "prove":
		prove(p, kd, *wdir, *be, *label, *out)
	default:
		log.Fatal("mode must be setup, witness or prove")
	}
}

func record(out string, row []string) {
	fmt.Println(row)
	if out == "" {
		return
	}
	newf := false
	if _, err := os.Stat(out); err != nil {
		newf = true
	}
	f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if newf {
		w.Write([]string{"device", "stage", "class", "backend", "constraints", "plot", "ms", "peak_rss_mb", "cpus", "pass"})
	}
	w.Write(row)
	w.Flush()
}

func f2(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }

func save(path string, v io.WriterTo) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if _, err := v.WriteTo(f); err != nil {
		log.Fatal(err)
	}
}

type rawWriter interface {
	WriteRawTo(io.Writer) (int64, error)
}
type rawWT struct{ rawWriter }

func (r rawWT) WriteTo(w io.Writer) (int64, error) { return r.WriteRawTo(w) }

func setup(p cellcover.Params, kd, be, label, out string) {
	os.MkdirAll(kd, 0o755)
	t := time.Now()
	var ccs constraint.ConstraintSystem
	var err error
	if be == "groth16" {
		ccs, err = frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, cellcover.New(p))
	} else {
		ccs, err = frontend.Compile(curve.ScalarField(), scs.NewBuilder, cellcover.New(p))
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("%s %s: %d constraints, compiled in %.1fs", p.Name(), be, ccs.GetNbConstraints(), time.Since(t).Seconds())
	save(filepath.Join(kd, be+".ccs"), ccs)
	t = time.Now()
	if be == "groth16" {
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			log.Fatal(err)
		}
		save(filepath.Join(kd, be+".pk"), rawWT{pk})
		save(filepath.Join(kd, be+".vk"), vk)
	} else {
		// unsafekzg: toxic waste known; acceptable for measurements only.
		srs, lag, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			log.Fatal(err)
		}
		pk, vk, err := plonk.Setup(ccs, srs, lag)
		if err != nil {
			log.Fatal(err)
		}
		save(filepath.Join(kd, be+".pk"), rawWT{pk})
		save(filepath.Join(kd, be+".vk"), vk)
	}
	record(out, []string{label, "setup", p.Name(), be, strconv.Itoa(ccs.GetNbConstraints()), "", f2(bench.Ms(t)), f2(bench.PeakRSSMB()), strconv.Itoa(runtime.GOMAXPROCS(0)), ""})
}

func wit(p cellcover.Params, ci int, area, wdir string, n int, pol geom.Policy) {
	m, err := dataset.LoadMap(area)
	if err != nil {
		log.Fatal(err)
	}
	plots, err := dataset.LoadPlots(area, 0)
	if err != nil {
		log.Fatal(err)
	}
	var sel []dataset.Plot
	for _, pl := range plots {
		if cellcover.ClassFor(geom.ShapeOf(pl.Poly, p.D, int64(p.T))) == ci {
			sel = append(sel, pl)
			if len(sel) == n {
				break
			}
		}
	}
	log.Printf("%d plots in class %s", len(sel), p.Name())
	mt := m.Commit()
	// registry with one leaf per selected plot; the rest are filler leaves
	leaves := make([]fr.Element, 1<<p.DepthReg)
	for i := range leaves {
		leaves[i] = p2.E(int64(i) + 1)
	}
	cps := make([]cellcover.Plot, len(sel))
	for i, pl := range sel {
		cps[i] = cellcover.Plot{Poly: pl.Poly, Salt: p2.E(int64(7919*i + 13)), Pk: p2.E(42), Cap: 1000, RegIdx: i}
		leaves[i] = cellcover.RegLeaf(cellcover.Commit(p, pl.Poly, cps[i].Salt), cps[i].Pk, cps[i].Cap)
	}
	reg := p2.NewTree(leaves, p.DepthReg)
	os.MkdirAll(wdir, 0o755)
	for i, pl := range sel {
		res, err := cellcover.Assign(p, cps[i], reg, m, mt, pol)
		if err != nil {
			log.Fatalf("plot %d: %v", pl.Index, err)
		}
		w, err := frontend.NewWitness(res.Assignment, curve.ScalarField())
		if err != nil {
			log.Fatal(err)
		}
		b, _ := w.MarshalBinary()
		name := fmt.Sprintf("%06d-%d.wit", pl.Index, map[bool]int{false: 0, true: 1}[res.Pass])
		if err := os.WriteFile(filepath.Join(wdir, name), b, 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

func load(path string, v io.ReaderFrom) {
	f, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	// buffered: the decoders issue many small reads, which are very slow on
	// a Windows drive mounted in WSL (/mnt/d) or a Docker bind mount
	if _, err := v.ReadFrom(bufio.NewReaderSize(f, 4<<20)); err != nil {
		log.Fatal(err)
	}
}

type unsafeReader interface {
	UnsafeReadFrom(io.Reader) (int64, error)
}

func loadRaw(path string, v unsafeReader) {
	f, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if _, err := v.UnsafeReadFrom(bufio.NewReaderSize(f, 4<<20)); err != nil {
		log.Fatal(err)
	}
}

func prove(p cellcover.Params, kd, wdir, be, label, out string) {
	files, _ := filepath.Glob(filepath.Join(wdir, "*.wit"))
	if len(files) == 0 {
		log.Fatalf("no witnesses in %s", wdir)
	}
	cpus := strconv.Itoa(runtime.GOMAXPROCS(0))
	var ccs constraint.ConstraintSystem
	var g16pk groth16.ProvingKey
	var g16vk groth16.VerifyingKey
	var plpk plonk.ProvingKey
	var plvk plonk.VerifyingKey
	t := time.Now()
	if be == "groth16" {
		ccs = groth16.NewCS(curve)
		g16pk, g16vk = groth16.NewProvingKey(curve), groth16.NewVerifyingKey(curve)
		load(filepath.Join(kd, be+".ccs"), ccs)
		loadRaw(filepath.Join(kd, be+".pk"), g16pk)
		load(filepath.Join(kd, be+".vk"), g16vk)
	} else {
		ccs = plonk.NewCS(curve)
		plpk, plvk = plonk.NewProvingKey(curve), plonk.NewVerifyingKey(curve)
		load(filepath.Join(kd, be+".ccs"), ccs)
		loadRaw(filepath.Join(kd, be+".pk"), plpk)
		load(filepath.Join(kd, be+".vk"), plvk)
	}
	debug.FreeOSMemory()
	nc := strconv.Itoa(ccs.GetNbConstraints())
	record(out, []string{label, "load", p.Name(), be, nc, "", f2(bench.Ms(t)), f2(bench.PeakRSSMB()), cpus, ""})
	for _, fn := range files {
		b, _ := os.ReadFile(fn)
		w, _ := witness.New(curve.ScalarField())
		if err := w.UnmarshalBinary(b); err != nil {
			log.Fatal(err)
		}
		pub, _ := w.Public()
		base := filepath.Base(fn)
		t := time.Now()
		if be == "groth16" {
			pr, err := groth16.Prove(ccs, g16pk, w)
			if err != nil {
				log.Fatalf("%s: %v", base, err)
			}
			ms := bench.Ms(t)
			if err := groth16.Verify(pr, g16vk, pub); err != nil {
				log.Fatalf("%s: verify: %v", base, err)
			}
			record(out, []string{label, "prove", p.Name(), be, nc, base[:6], f2(ms), f2(bench.PeakRSSMB()), cpus, base[7:8]})
		} else {
			pr, err := plonk.Prove(ccs, plpk, w)
			if err != nil {
				log.Fatalf("%s: %v", base, err)
			}
			ms := bench.Ms(t)
			if err := plonk.Verify(pr, plvk, pub); err != nil {
				log.Fatalf("%s: verify: %v", base, err)
			}
			record(out, []string{label, "prove", p.Name(), be, nc, base[:6], f2(ms), f2(bench.PeakRSSMB()), cpus, base[7:8]})
		}
	}
}
