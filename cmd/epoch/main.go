// Command epoch runs the operator side of one epoch end to end.
//
//	setup  compile and set up the batch leaf (BLS12-377), the aggregator
//	       (BW6-761) and the wrap (BN254), and export the Solidity verifier
//	run    build a workload from a prepared area (plot verdicts proved by
//	       gateways with the CellCover class keys, harvests, lots), replay it,
//	       prove the batch leaves on m workers, aggregate, wrap, and write the
//	       per-stage times and peak memory plus the calldata for the contract
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/groth16"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bw6761"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"golang.org/x/crypto/sha3"

	"github.com/Hpgbao2204/zk-eudr/circuits/agg"
	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/circuits/wrap"
	"github.com/Hpgbao2204/zk-eudr/internal/bench"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/keys"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
	"github.com/Hpgbao2204/zk-eudr/internal/wire"
)

var (
	keyDir  = flag.String("keys", "keys", "key directory")
	B       = flag.Int("b", 8, "records per batch")
	L       = flag.Int("l", 4, "batch proofs per epoch")
	Q       = flag.Int("q", 8, "CellCover proof slots per epoch")
	classes = flag.String("classes", "0,1", "CellCover classes accepted by the aggregator")
	area    = flag.String("area", "", "prepared area")
	workers = flag.Int("m", 2, "parallel batch provers")
	seed    = flag.Int64("seed", 1, "workload seed")
	label   = flag.String("label", "D1", "device label")
	out     = flag.String("out", "", "append stage rows to this CSV")
	calldir = flag.String("calldata", "", "write calldata JSON here")
	soldir  = flag.String("sol", "contracts/src/generated", "Solidity verifier output (setup)")
	noWrap  = flag.Bool("nowrap", false, "skip the BN254 wrap (small test machines)")
)

func cls() []int {
	var r []int
	for _, s := range strings.Split(*classes, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			log.Fatal(err)
		}
		r = append(r, v)
	}
	return r
}

func dirs() (string, string, string) {
	tag := fmt.Sprintf("b%d", *B)
	at := fmt.Sprintf("b%d-l%d-q%d-c%s", *B, *L, *Q, strings.ReplaceAll(*classes, ",", ""))
	return filepath.Join(*keyDir, "batch-"+tag), filepath.Join(*keyDir, "agg-"+at), filepath.Join(*keyDir, "wrap-"+at)
}

func classDir(i int) string { return filepath.Join(*keyDir, cellcover.Classes[i].Name()) }

func compile(id ecc.ID, c frontend.Circuit) constraint.ConstraintSystem {
	cs, err := frontend.Compile(id.ScalarField(), r1cs.NewBuilder[constraint.U64], c)
	if err != nil {
		log.Fatal(err)
	}
	return cs
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func row(stage string, cons int, ms float64, extra string) {
	r := []string{*label, stage, strconv.Itoa(*B), strconv.Itoa(*L), strconv.Itoa(*Q), strconv.Itoa(*workers), strconv.Itoa(cons),
		strconv.FormatFloat(ms, 'f', 1, 64), strconv.FormatFloat(bench.PeakRSSMB(), 'f', 1, 64), extra}
	log.Println(strings.Join(r, ","))
	if *out == "" {
		return
	}
	_, statErr := os.Stat(*out)
	f, err := os.OpenFile(*out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	must(err)
	defer f.Close()
	if statErr != nil {
		fmt.Fprintln(f, "device,stage,B,L,Q,m,constraints,ms,peak_rss_mb,extra")
	}
	fmt.Fprintln(f, strings.Join(r, ","))
}

func batchVK(g *keys.Groth16) agg.VK {
	v, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](g.VK)
	must(err)
	return v
}

func aggCircuit(bk *keys.Groth16) *agg.Circuit {
	var vks []agg.VK
	var ccCS constraint.ConstraintSystem
	for _, i := range cls() {
		g, err := keys.LoadGroth16(classDir(i), ecc.BLS12_377, false)
		if err != nil {
			log.Fatalf("class %d keys (run provebench -mode setup first): %v", i, err)
		}
		vks = append(vks, batchVK(g))
		ccCS = g.CS
	}
	return agg.New(agg.Params{L: *L, Q: *Q, B: *B}, batchVK(bk), vks, bk.CS, ccCS)
}

func setup() {
	bd, ad, wd := dirs()
	var bk *keys.Groth16
	if keys.Exists(bd) {
		var err error
		bk, err = keys.LoadGroth16(bd, ecc.BLS12_377, false)
		must(err)
	} else {
		t := time.Now()
		cs := compile(ecc.BLS12_377, batch.New(batch.Default(*B)))
		pk, vk, err := groth16.Setup(cs)
		must(err)
		bk = &keys.Groth16{CS: cs, PK: pk, VK: vk}
		must(keys.SaveGroth16(bd, bk))
		row("setup-batch", cs.GetNbConstraints(), bench.Ms(t), "")
	}
	var acs constraint.ConstraintSystem
	var avk groth16.VerifyingKey
	if keys.Exists(ad) {
		ak, err := keys.LoadGroth16(ad, ecc.BW6_761, false)
		must(err)
		acs, avk = ak.CS, ak.VK
	} else {
		t := time.Now()
		acs = compile(ecc.BW6_761, aggCircuit(bk))
		apk, vk, err := groth16.Setup(acs)
		must(err)
		avk = vk
		must(keys.SaveGroth16(ad, &keys.Groth16{CS: acs, PK: apk, VK: avk}))
		row("setup-agg", acs.GetNbConstraints(), bench.Ms(t), "")
	}
	if *noWrap {
		return
	}
	sol := filepath.Join(*soldir, "EpochVerifier.sol")
	if keys.Exists(wd) {
		if _, err := os.Stat(sol); err == nil {
			log.Printf("wrap keys exist in %s, skipping setup", wd)
			return
		}
	}
	t := time.Now()
	fv, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl](avk)
	must(err)
	wcs := compile(ecc.BN254, wrap.New(acs, fv))
	wpk, wvk, err := groth16.Setup(wcs)
	must(err)
	must(keys.SaveGroth16(wd, &keys.Groth16{CS: wcs, PK: wpk, VK: wvk}))
	row("setup-wrap", wcs.GetNbConstraints(), bench.Ms(t), "")
	must(os.MkdirAll(*soldir, 0o755))
	f, err := os.Create(sol)
	must(err)
	defer f.Close()
	must(wvk.ExportSolidity(f, solidity.WithHashToFieldFunction(sha3.NewLegacyKeccak256())))
}

type gw struct {
	plot cellcover.Plot
	cls  int
	cm   blsfr.Element
	b    int64
	pr   agg.Proof
}

func bi(e blsfr.Element) *big.Int { var b big.Int; e.BigInt(&b); return &b }

func run() {
	rng := rand.New(rand.NewSource(*seed))
	bd, ad, wd := dirs()
	bk, err := keys.LoadGroth16(bd, ecc.BLS12_377, true)
	must(err)
	m, err := dataset.LoadMap(*area)
	must(err)
	all, err := dataset.LoadPlots(*area, 0)
	must(err)
	mt := m.Commit()
	bp := batch.Default(*B)
	pol := geom.Policy{Kappa: 0, KappaL: -1}
	nu := cellcover.Nu(m.Ver, pol)

	// workload sized to the epoch: plot verdicts, harvests, lots
	capRec := (*L) * (*B)
	nPlot := *Q
	if nPlot > capRec/3 {
		nPlot = capRec / 3
	}
	allowed := map[int]int{}
	for k, c := range cls() {
		allowed[c] = k
	}
	var sel []gw
	for _, pl := range all {
		ci := cellcover.ClassFor(geom.ShapeOf(pl.Poly, cellcover.AreaD, cellcover.AreaT))
		if _, ok := allowed[ci]; ok {
			sel = append(sel, gw{cls: ci, plot: cellcover.Plot{Poly: pl.Poly}})
			if len(sel) == nPlot+1+nPlot/4 {
				break
			}
		}
	}
	if len(sel) < nPlot+1 {
		log.Fatalf("only %d plots fit the classes", len(sel))
	}
	coops := []*batch.Key{batch.NewKey(), batch.NewKey(), batch.NewKey()}
	trader := batch.NewKey()
	leaves := make([]blsfr.Element, 1<<bp.DR)
	for i := range sel {
		k := coops[i%len(coops)]
		sel[i].plot.Salt = p2.E(rng.Int63())
		sel[i].plot.Pk, sel[i].plot.Cap, sel[i].plot.RegIdx = k.PKH(), 1<<40, i
		sel[i].cm = cellcover.Commit(cellcover.Classes[sel[i].cls], sel[i].plot.Poly, sel[i].plot.Salt)
		leaves[i] = cellcover.RegLeaf(sel[i].cm, k.PKH(), 1<<40)
	}
	tIdx := len(sel)
	leaves[tIdx] = p2.Hash(p2.E(0), trader.PKH(), p2.E(0))
	reg := p2.NewTree(leaves, bp.DR)

	// gateways (not timed as operator work)
	ckeys := map[int]*keys.Groth16{}
	popt := stdgroth16.GetNativeProverOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField())
	for i := 0; i < nPlot; i++ {
		g := &sel[i]
		if ckeys[g.cls] == nil {
			ckeys[g.cls], err = keys.LoadGroth16(classDir(g.cls), ecc.BLS12_377, true)
			must(err)
		}
		res, err := cellcover.Assign(cellcover.Classes[g.cls], g.plot, reg, m, mt, pol)
		must(err)
		g.b = map[bool]int64{true: 1, false: 0}[res.Pass]
		w, err := frontend.NewWitness(res.Assignment, ecc.BLS12_377.ScalarField())
		must(err)
		t := time.Now()
		pr, err := groth16.Prove(ckeys[g.cls].CS, ckeys[g.cls].PK, w, popt)
		must(err)
		pub, _ := w.Public()
		g.pr = agg.Proof{Proof: pr, Public: pub}
		row("gateway-"+cellcover.Classes[g.cls].Name(), ckeys[g.cls].CS.GetNbConstraints(), bench.Ms(t), strconv.FormatInt(g.b, 10))
	}
	ckeys = nil

	st := batch.NewState(bp, nu, mt.Root(), reg)
	var recs []*batch.Record
	plotAt := map[int]int{} // record index -> plot
	for i := 0; i < nPlot; i++ {
		plotAt[len(recs)] = i
		recs = append(recs, &batch.Record{Kind: batch.KindPlot, Cm: sel[i].cm, B: sel[i].b})
	}
	type hv struct {
		nf blsfr.Element
		w  int64
	}
	var hs []hv
	for len(recs) < capRec {
		if len(hs) < 2 || rng.Intn(3) > 0 {
			i := rng.Intn(len(sel)) // includes plots never proved: flagged harvests
			k := coops[i%len(coops)]
			r := &batch.Record{Kind: batch.KindHarvest, Cm: sel[i].cm, W: 100 + rng.Int63n(900), Season: 2026, Cap: 1 << 40, Signer: k, RegIdx: i, Nonce: p2.E(rng.Int63())}
			r.Sig = k.Sign(bp.Hash(r, nu))
			hs = append(hs, hv{bp.Nf(r), r.W})
			recs = append(recs, r)
			continue
		}
		n := 1 + rng.Intn(bp.M)
		var in []batch.Input
		var sum int64
		for t := 0; t < n; t++ {
			h := &hs[rng.Intn(len(hs))]
			q := h.w / 16 // consume 4q, output q (gamma = 250 per mille)
			if q == 0 {
				continue
			}
			h.w -= 4 * q
			in = append(in, batch.Input{Nf: h.nf, Q: 4 * q, Gamma: 3})
			sum += q
		}
		if len(in) == 0 {
			continue
		}
		r := &batch.Record{Kind: batch.KindLot, Dds: p2.E(rng.Int63()), In: in, QLot: sum, Ts: []int64{1, 2, 3}, Signer: trader, RegIdx: tIdx}
		r.Sig = trader.Sign(bp.Hash(r, nu))
		recs = append(recs, r)
	}

	cc := map[int]agg.CC{}
	for ri, pi := range plotAt {
		cc[ri] = agg.CC{Proof: sel[pi].pr, Class: allowed[sel[pi].cls]}
	}
	proveEpoch(st, bk, recs, cc, ad, wd)
}

// proveEpoch proves recs (at most L*B, the rest padded) from the current state.
// cc maps the index of each plot-verdict record in recs to its CellCover proof.
// dummyCC pads the CellCover slots of an epoch that has no plot records.
var dummyCC *agg.CC

// epochFile is the calldata file name written by proveEpoch.
var epochFile = "epoch.json"

func proveEpoch(st *batch.State, bk *keys.Groth16, recs []*batch.Record, cc map[int]agg.CC, ad, wd string) {
	nu, rmap, rreg := st.Nu, st.Rmap, st.RegRoot
	var err error
	// replay
	t := time.Now()
	s0 := st.Snap()
	var circs []*batch.Circuit
	var ccs []agg.CC
	for j := 0; j < *L; j++ {
		lo, hi := min(j*(*B), len(recs)), min((j+1)*(*B), len(recs))
		c, _, _, err := st.Batch(recs[lo:hi])
		must(err)
		circs = append(circs, c)
		for i := lo; i < hi; i++ {
			if p, ok := cc[i]; ok {
				p.To = i
				ccs = append(ccs, p)
			}
		}
	}
	s1 := st.Snap()
	row("replay", 0, bench.Ms(t), fmt.Sprintf("records=%d flagged=%d", s1.Cnt-s0.Cnt, s1.Fl-s0.Fl))

	// batch leaves in parallel
	bopt := stdgroth16.GetNativeProverOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField())
	bproofs := make([]agg.Proof, *L)
	t = time.Now()
	var wg sync.WaitGroup
	jobs := make(chan int)
	for k := 0; k < *workers; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				w, err := frontend.NewWitness(circs[j], ecc.BLS12_377.ScalarField())
				must(err)
				tj := time.Now()
				pr, err := groth16.Prove(bk.CS, bk.PK, w, bopt)
				must(err)
				pub, _ := w.Public()
				bproofs[j] = agg.Proof{Proof: pr, Public: pub}
				row("batch-leaf", bk.CS.GetNbConstraints(), bench.Ms(tj), strconv.Itoa(j))
			}
		}()
	}
	for j := 0; j < *L; j++ {
		jobs <- j
	}
	close(jobs)
	wg.Wait()
	row("batch-all", bk.CS.GetNbConstraints(), bench.Ms(t), "")
	bk.PK = nil

	// aggregate
	var x [agg.NStmt]*big.Int
	x[0], x[1], x[2], x[3] = big.NewInt(int64(s0.N)), big.NewInt(int64(s1.N)), bi(s0.Acc), bi(s1.Acc)
	x[4], x[5], x[6], x[7] = big.NewInt(int64(s0.VN)), big.NewInt(int64(s1.VN)), bi(s0.V), bi(s1.V)
	x[8], x[9], x[10], x[11] = bi(s0.St), bi(s1.St), big.NewInt(s0.Cnt), big.NewInt(s1.Cnt)
	x[12], x[13], x[14], x[15], x[16] = big.NewInt(s0.Fl), big.NewInt(s1.Fl), bi(nu), bi(rmap), bi(rreg)
	ak, err := keys.LoadGroth16(ad, ecc.BW6_761, true)
	must(err)
	// unused CellCover slots need some well-formed proof (inactive, not checked)
	var dc agg.CC
	switch {
	case len(ccs) > 0:
		dc = ccs[0]
	case dummyCC != nil:
		dc = *dummyCC
	default:
		log.Fatal("epoch without plot records and no padding CellCover proof")
	}
	a, err := agg.Assign(agg.Params{L: *L, Q: *Q, B: *B}, x, bproofs, ccs, bproofs[0], dc)
	must(err)
	aw, err := frontend.NewWitness(a, ecc.BW6_761.ScalarField())
	must(err)
	t = time.Now()
	apr, err := groth16.Prove(ak.CS, ak.PK, aw, stdgroth16.GetNativeProverOptions(ecc.BN254.ScalarField(), ecc.BW6_761.ScalarField()))
	must(err)
	row("aggregate", ak.CS.GetNbConstraints(), bench.Ms(t), strconv.Itoa(len(ccs)))
	ak.PK = nil
	apub, _ := aw.Public()

	if *noWrap {
		return
	}
	// wrap
	wk, err := keys.LoadGroth16(wd, ecc.BN254, true)
	must(err)
	wp, err := stdgroth16.ValueOfProof[sw_bw6761.G1Affine, sw_bw6761.G2Affine](apr)
	must(err)
	ww, err := stdgroth16.ValueOfWitness[sw_bw6761.ScalarField](apub)
	must(err)
	hx := agg.StatementHash(x)
	wa := &wrap.Circuit{HX: hx, P: wp, W: ww}
	wwit, err := frontend.NewWitness(wa, ecc.BN254.ScalarField())
	must(err)
	t = time.Now()
	kopt := sha3.NewLegacyKeccak256
	wpr, err := groth16.Prove(wk.CS, wk.PK, wwit, backend.WithProverHashToFieldFunction(kopt()))
	must(err)
	row("wrap", wk.CS.GetNbConstraints(), bench.Ms(t), "")
	wpub, _ := wwit.Public()
	must(groth16.Verify(wpr, wk.VK, wpub, backend.WithVerifierHashToFieldFunction(kopt())))

	if *calldir != "" {
		words := make([]string, agg.NStmt)
		for i, v := range x {
			words[i] = "0x" + fmt.Sprintf("%064x", v)
		}
		h := sha256.New()
		for _, v := range x {
			var b [32]byte
			v.FillBytes(b[:])
			h.Write(b[:])
		}
		cd := map[string]any{
			"x":      words,
			"hx":     "0x" + fmt.Sprintf("%064x", hx),
			"sha256": "0x" + hex.EncodeToString(h.Sum(nil)),
			"proof":  "0x" + hex.EncodeToString(wpr.(*groth16bn254.Proof).MarshalSolidity()),
		}
		must(os.MkdirAll(*calldir, 0o755))
		b, _ := json.MarshalIndent(cd, "", "  ")
		must(os.WriteFile(filepath.Join(*calldir, epochFile), b, 0o644))
	}
}

// fromLog proves epoch -epoch of a registration log written by the listener,
// replaying the earlier epochs (as given by the checkpoints) without proving.
func fromLog(logPath, ckPath, worldPath string, e int) {
	var w struct{ Nu, Rmap, Rreg string }
	b, err := os.ReadFile(worldPath)
	must(err)
	must(json.Unmarshal(b, &w))
	nu, _ := wire.P(w.Nu)
	rmap, _ := wire.P(w.Rmap)
	rreg, _ := wire.P(w.Rreg)
	var ends []uint64
	cb, err := os.ReadFile(ckPath)
	must(err)
	for _, line := range bytes.Split(bytes.TrimSpace(cb), []byte("\n")) {
		var ck struct{ N uint64 }
		must(json.Unmarshal(line, &ck))
		ends = append(ends, ck.N)
	}
	if e < 1 || e > len(ends) {
		log.Fatalf("epoch %d not checkpointed (%d checkpoints)", e, len(ends))
	}
	lb, err := os.ReadFile(logPath)
	must(err)
	var ws []wire.Rec
	for _, line := range bytes.Split(bytes.TrimSpace(lb), []byte("\n")) {
		var en struct{ Rec wire.Rec }
		must(json.Unmarshal(line, &en))
		ws = append(ws, en.Rec)
	}
	recs := make([]*batch.Record, len(ws))
	for i := range ws {
		recs[i], err = ws[i].ToBatch()
		must(err)
	}
	st := batch.NewState(batch.Default(*B), nu, rmap, nil)
	st.RegRoot = rreg
	start := uint64(0)
	// replay earlier epochs (already settled) to rebuild the state
	for k := 0; k < e-1; k++ {
		for lo := start; lo < ends[k]; lo += uint64(*B) {
			_, _, _, err := st.Batch(recs[lo:min(lo+uint64(*B), ends[k])])
			must(err)
		}
		start = ends[k]
	}
	cur := recs[start:ends[e-1]]
	if len(cur) > (*L)*(*B) {
		log.Fatalf("epoch %d has %d records > L*B = %d", e, len(cur), (*L)*(*B))
	}
	mk := func(n int) agg.CC {
		wr := ws[n]
		raw, err := wire.UnH(wr.Proof)
		must(err)
		pr := groth16.NewProof(ecc.BLS12_377)
		_, err = pr.ReadFrom(bytes.NewReader(raw))
		must(err)
		pub, _ := witness.New(ecc.BLS12_377.ScalarField())
		ch := make(chan any, 5)
		for _, v := range []blsfr.Element{recs[n].Cm, nu, rmap, rreg} {
			ch <- bi(v)
		}
		ch <- recs[n].B
		close(ch)
		must(pub.Fill(5, 0, ch))
		return agg.CC{Proof: agg.Proof{Proof: pr, Public: pub}, Class: wr.Class}
	}
	cc := map[int]agg.CC{}
	for i := range cur {
		if ws[int(start)+i].Kind == batch.KindPlot {
			cc[i] = mk(int(start) + i)
		}
	}
	for n := range ws {
		if ws[n].Kind == batch.KindPlot {
			d := mk(n)
			dummyCC = &d
			break
		}
	}
	bd, ad, wd := dirs()
	bk, err := keys.LoadGroth16(bd, ecc.BLS12_377, true)
	must(err)
	proveEpoch(st, bk, cur, cc, ad, wd)
}

func main() {
	mode := flag.String("mode", "", "setup | run | log | replay")
	logPath := flag.String("log", "data/run/log.jsonl", "registration log (mode log)")
	ckPath := flag.String("ck", "data/run/checkpoints.jsonl", "checkpoints (mode log)")
	world := flag.String("world", "data/run/world.json", "world file (mode log)")
	ep := flag.Int("epoch", 1, "epoch to prove (mode log)")
	flag.Parse()
	switch *mode {
	case "setup":
		setup()
	case "run":
		run()
	case "log":
		fromLog(*logPath, *ckPath, *world, *ep)
	case "replay":
		replay()
	default:
		log.Fatal("mode must be setup or run")
	}
}
