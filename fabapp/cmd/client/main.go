// Command client plays the cooperatives, their gateways and the traders.
//
//	prepare  pick plots of a prepared area, register keys, prove the plot
//	         verdicts with the CellCover class keys (gateway work), and write
//	         the world (keys, registry, chaincode config, plot-verdict records)
//	load     configure the chaincode, submit the plot verdicts, then submit
//	         harvests and lots as a Poisson stream at -rate records/s for -dur,
//	         recording submit-to-commit latency per record
package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/hyperledger/fabric-gateway/pkg/client"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/fabapp/internal/conn"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/keys"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
	"github.com/Hpgbao2204/zk-eudr/internal/wire"
)

// World is everything the client and the operator share (kept local, never committed).
type World struct {
	Nu, Rmap, Rreg string
	Coops          []string // private keys (hex)
	Trader         string
	TraderIdx      int
	Registry       []string // registry leaves
	Plots          []struct {
		RegIdx int
		Cm     string
		Coop   int
	}
}

var bp = batch.Default(8)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func prepare(area, keyDir, out, classes string, n int, seed int64) {
	rng := rand.New(rand.NewSource(seed))
	m, err := dataset.LoadMap(area)
	must(err)
	all, err := dataset.LoadPlots(area, 0)
	must(err)
	mt := m.Commit()
	pol := geom.Policy{Kappa: 0, KappaL: -1}
	var cls []int
	pos := map[int]int{}
	for _, s := range strings.Split(classes, ",") {
		c, _ := strconv.Atoi(s)
		pos[c] = len(cls)
		cls = append(cls, c)
	}
	type pick struct {
		pl  cellcover.Plot
		cls int
		cm  fr.Element
	}
	var picks []pick
	for _, p := range all {
		c := cellcover.ClassFor(geom.ShapeOf(p.Poly, cellcover.AreaD, cellcover.AreaT))
		if _, ok := pos[c]; ok {
			picks = append(picks, pick{pl: cellcover.Plot{Poly: p.Poly}, cls: c})
			if len(picks) == n {
				break
			}
		}
	}
	coops := []*batch.Key{batch.NewKey(), batch.NewKey(), batch.NewKey()}
	trader := batch.NewKey()
	leaves := make([]fr.Element, 1<<bp.DR)
	w := World{Trader: wire.H(trader.Bytes()), TraderIdx: len(picks)}
	for _, k := range coops {
		w.Coops = append(w.Coops, wire.H(k.Bytes()))
	}
	for i := range picks {
		k := coops[i%3]
		picks[i].pl.Salt = p2.E(rng.Int63())
		picks[i].pl.Pk, picks[i].pl.Cap, picks[i].pl.RegIdx = k.PKH(), 1<<40, i
		picks[i].cm = cellcover.Commit(cellcover.Classes[picks[i].cls], picks[i].pl.Poly, picks[i].pl.Salt)
		leaves[i] = cellcover.RegLeaf(picks[i].cm, k.PKH(), 1<<40)
		w.Plots = append(w.Plots, struct {
			RegIdx int
			Cm     string
			Coop   int
		}{i, wire.F(picks[i].cm), i % 3})
	}
	leaves[len(picks)] = p2.Hash(p2.E(0), trader.PKH(), p2.E(0))
	reg := p2.NewTree(leaves, bp.DR)
	for i := 0; i <= len(picks); i++ {
		w.Registry = append(w.Registry, wire.F(leaves[i]))
	}
	nu := cellcover.Nu(m.Ver, pol)
	w.Nu, w.Rmap, w.Rreg = wire.F(nu), wire.F(mt.Root()), wire.F(reg.Root())
	must(os.MkdirAll(out, 0o700))
	b, _ := json.MarshalIndent(w, "", " ")
	must(os.WriteFile(filepath.Join(out, "world.json"), b, 0o600))
	// chaincode config: class verifying keys in the order of -classes
	cfg := map[string]any{"nu": w.Nu, "rmap": w.Rmap, "rreg": w.Rreg}
	var vks []string
	ck := map[int]*keys.Groth16{}
	for _, c := range cls {
		g, err := keys.LoadGroth16(filepath.Join(keyDir, cellcover.Classes[c].Name()), ecc.BLS12_377, true)
		must(err)
		ck[c] = g
		var vb bytes.Buffer
		g.VK.WriteTo(&vb)
		vks = append(vks, wire.H(vb.Bytes()))
	}
	cfg["class_vks"] = vks
	b, _ = json.Marshal(cfg)
	must(os.WriteFile(filepath.Join(out, "config.json"), b, 0o600))
	// gateway proofs
	f, err := os.Create(filepath.Join(out, "plots.jsonl"))
	must(err)
	defer f.Close()
	opt := stdgroth16.GetNativeProverOptions(ecc.BW6_761.ScalarField(), ecc.BLS12_377.ScalarField())
	for i, p := range picks {
		res, err := cellcover.Assign(cellcover.Classes[p.cls], p.pl, reg, m, mt, pol)
		must(err)
		wt, _ := frontend.NewWitness(res.Assignment, ecc.BLS12_377.ScalarField())
		pr, err := groth16.Prove(ck[p.cls].CS, ck[p.cls].PK, wt, opt)
		must(err)
		var pb bytes.Buffer
		pr.WriteTo(&pb)
		rec := wire.Rec{Kind: batch.KindPlot, Cm: wire.F(p.cm), B: map[bool]int64{true: 1}[res.Pass], Class: pos[p.cls], Proof: wire.H(pb.Bytes())}
		b, _ := json.Marshal(rec)
		f.Write(append(b, '\n'))
		log.Printf("plot %d/%d proved (class %d, pass %v)", i+1, len(picks), p.cls, res.Pass)
	}
}

func loadWorld(dir string) (*World, *p2.Tree, []*batch.Key, *batch.Key, fr.Element) {
	b, err := os.ReadFile(filepath.Join(dir, "world.json"))
	must(err)
	var w World
	must(json.Unmarshal(b, &w))
	leaves := make([]fr.Element, 1<<bp.DR)
	for i, s := range w.Registry {
		leaves[i], err = wire.P(s)
		must(err)
	}
	var coops []*batch.Key
	for _, s := range w.Coops {
		kb, _ := wire.UnH(s)
		k, err := batch.KeyFromBytes(kb)
		must(err)
		coops = append(coops, k)
	}
	tb, _ := wire.UnH(w.Trader)
	trader, err := batch.KeyFromBytes(tb)
	must(err)
	nu, _ := wire.P(w.Nu)
	return &w, p2.NewTree(leaves, bp.DR), coops, trader, nu
}

func path(reg *p2.Tree, i int) []string {
	var r []string
	for _, e := range reg.Path(i) {
		r = append(r, wire.F(e))
	}
	return r
}

type harvest struct {
	nf   fr.Element
	w    int64
	busy bool // an uncommitted lot spends it
}

func load(dir, tn, peer, channel, ccName, label, out string, rate float64, dur time.Duration, seed int64, conc int) {
	rng := rand.New(rand.NewSource(seed))
	w, reg, coops, trader, nu := loadWorld(dir)
	gw, cc, err := conn.Open(tn, peer)
	must(err)
	defer cc.Close()
	defer gw.Close()
	ct := gw.GetNetwork(channel).GetContract(ccName)
	cfg, err := os.ReadFile(filepath.Join(dir, "config.json"))
	must(err)
	if _, err := ct.SubmitTransaction("SetConfig", string(cfg)); err != nil {
		log.Printf("SetConfig: %v (already set?)", err)
	}
	f, err := os.Create(out)
	must(err)
	cw := csv.NewWriter(f)
	cw.Write([]string{"device", "kind", "submit_ms", "endorse_ms", "commit_ms", "ok", "block"})
	var mu sync.Mutex
	rec := func(kind string, t0 time.Time, te time.Duration, tc time.Duration, ok bool, block uint64) {
		mu.Lock()
		cw.Write([]string{label, kind, strconv.FormatInt(t0.UnixMilli(), 10), fmt.Sprint(te.Milliseconds()), fmt.Sprint(tc.Milliseconds()), strconv.FormatBool(ok), fmt.Sprint(block)})
		mu.Unlock()
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	submit := func(fn, kind string, js []byte, done func(ok bool)) {
		if done == nil {
			done = func(bool) {}
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			t0 := time.Now()
			_, commit, err := ct.SubmitAsync(fn, client.WithArguments(string(js)))
			te := time.Since(t0)
			if err != nil {
				log.Printf("%s endorse: %v", kind, err)
				rec(kind, t0, te, 0, false, 0)
				done(false)
				return
			}
			st, err := commit.Status()
			ok := err == nil && st.Successful
			var blk uint64
			if st != nil {
				blk = st.BlockNumber
			}
			rec(kind, t0, te, time.Since(t0), ok, blk)
			if !ok {
				log.Printf("%s commit: status %v err %v", kind, st, err)
			}
			done(ok)
		}()
	}
	// plot verdicts first
	pf, err := os.ReadFile(filepath.Join(dir, "plots.jsonl"))
	must(err)
	for _, line := range bytes.Split(bytes.TrimSpace(pf), []byte("\n")) {
		submit("PlotVerdict", "plot", line, nil)
	}
	wg.Wait()
	// Poisson stream of harvests (2/3) and lots (1/3). Like a real cooperative
	// or trader, a client does not submit a second record that touches the
	// same ledger keys (plot capacity, harvest residual) before the first one
	// commits, and lots spend only committed harvests.
	var hs []*harvest
	var hmu sync.Mutex
	busyPlot := map[int]bool{}
	end := time.Now().Add(dur)
	for time.Now().Before(end) {
		time.Sleep(time.Duration(rng.ExpFloat64() / rate * float64(time.Second)))
		hmu.Lock()
		var free []*harvest
		for _, h := range hs {
			if !h.busy && h.w/16 > 0 {
				free = append(free, h)
			}
		}
		hmu.Unlock()
		if len(free) < 4 || rng.Intn(3) > 0 {
			hmu.Lock()
			var idle []int
			for i := range w.Plots {
				if !busyPlot[i] {
					idle = append(idle, i)
				}
			}
			if len(idle) == 0 {
				hmu.Unlock()
				continue
			}
			i := idle[rng.Intn(len(idle))]
			busyPlot[i] = true
			hmu.Unlock()
			p := w.Plots[i]
			cm, _ := wire.P(p.Cm)
			r := &batch.Record{Kind: batch.KindHarvest, Cm: cm, W: 100 + rng.Int63n(900), Season: 2026, Cap: 1 << 40,
				Nonce: p2.E(rng.Int63()), Signer: coops[p.Coop], RegIdx: p.RegIdx}
			r.Sig = r.Signer.Sign(bp.Hash(r, nu))
			wr := wire.FromBatch(r)
			wr.RegPath = path(reg, p.RegIdx)
			js, _ := json.Marshal(wr)
			h := &harvest{nf: bp.Nf(r), w: r.W}
			submit("Harvest", "harvest", js, func(ok bool) {
				hmu.Lock()
				busyPlot[i] = false
				hmu.Unlock()
				if ok {
					// the gateway reports commit on its own peer; give the
					// other org's peer time to commit the block too
					time.AfterFunc(2*time.Second, func() {
						hmu.Lock()
						hs = append(hs, h)
						hmu.Unlock()
					})
				}
			})
			continue
		}
		var in []batch.Input
		var used []*harvest
		var spent []int64
		var sum int64
		hmu.Lock()
		rng.Shuffle(len(free), func(a, b int) { free[a], free[b] = free[b], free[a] })
		for t := 0; t < 1+rng.Intn(bp.M) && t < len(free); t++ {
			h := free[t]
			q := h.w / 16
			h.w -= 4 * q
			h.busy = true
			in = append(in, batch.Input{Nf: h.nf, Q: 4 * q, Gamma: 3})
			used, spent = append(used, h), append(spent, 4*q)
			sum += q
		}
		hmu.Unlock()
		r := &batch.Record{Kind: batch.KindLot, Dds: p2.E(rng.Int63()), In: in, QLot: sum,
			Ts: []int64{time.Now().Unix() - 3, time.Now().Unix()}, Signer: trader, RegIdx: w.TraderIdx}
		r.Sig = trader.Sign(bp.Hash(r, nu))
		wr := wire.FromBatch(r)
		wr.RegPath = path(reg, w.TraderIdx)
		js, _ := json.Marshal(wr)
		submit("Lot", "lot", js, func(ok bool) {
			hmu.Lock()
			for k, h := range used {
				h.busy = false
				if !ok {
					h.w += spent[k]
				}
			}
			hmu.Unlock()
		})
	}
	wg.Wait()
	cw.Flush()
}

func main() {
	mode := flag.String("mode", "", "prepare | load")
	area := flag.String("area", "", "prepared area (prepare)")
	keyDir := flag.String("keys", "keys", "key directory (prepare)")
	dir := flag.String("world", "data/run", "world directory")
	classes := flag.String("classes", "0,1", "CellCover classes (order = class index in records)")
	n := flag.Int("plots", 32, "plots (prepare)")
	tn := flag.String("tn", "", "fabric-samples/test-network (load)")
	peer := flag.String("peer", "localhost:7051", "peer gateway endpoint")
	channel := flag.String("channel", "eudr", "channel")
	ccName := flag.String("cc", "zkeudr", "chaincode name")
	rate := flag.Float64("rate", 5, "records per second (load)")
	dur := flag.Duration("dur", time.Minute, "load duration")
	conc := flag.Int("conc", 64, "max in-flight submissions")
	label := flag.String("label", "fabric", "label in the CSV")
	out := flag.String("out", "results/rq4_latency.csv", "latency CSV (load)")
	seed := flag.Int64("seed", 1, "seed")
	flag.Parse()
	switch *mode {
	case "prepare":
		prepare(*area, *keyDir, *dir, *classes, *n, *seed)
	case "load":
		load(*dir, *tn, *peer, *channel, *ccName, *label, *out, *rate, *dur, *seed, *conc)
	default:
		log.Fatal("mode must be prepare or load")
	}
}
