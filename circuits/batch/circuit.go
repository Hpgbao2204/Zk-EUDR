package batch

import (
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/poseidon2"
	"github.com/consensys/gnark/std/signature/eddsa"

	"github.com/Hpgbao2204/zk-eudr/circuits/gad"
)

// Op is one state-tree access.
type Op struct {
	Present, OldVal, NewVal frontend.Variable
	Sib                     []frontend.Variable
}

// Slot is the witness of one record.
type Slot struct {
	IsPlot, IsHarv, IsLot frontend.Variable
	// harvest
	W, Season, Cap, Nonce frontend.Variable
	// lot
	Dds                   frontend.Variable
	InNf, InQ, InG, InAct []frontend.Variable
	InOmega, InB          []frontend.Variable
	Ts, TsAct             []frontend.Variable
	QLot                  frontend.Variable
	// signer
	Pub     eddsa.PublicKey
	Sig     eddsa.Signature
	RegIdx  frontend.Variable
	RegPath []frontend.Variable
	// trees
	LogSib, VerSib []frontend.Variable
	Ops            []Op
	Zeta           frontend.Variable
}

// Circuit is the batch-leaf relation.
type Circuit struct {
	P Params `gnark:"-"`
	// chained statement (public)
	N0, N1, Acc0, Acc1 frontend.Variable `gnark:",public"`
	VN0, VN1, V0, V1   frontend.Variable `gnark:",public"`
	St0, St1           frontend.Variable `gnark:",public"`
	Cnt0, Cnt1         frontend.Variable `gnark:",public"`
	Fl0, Fl1           frontend.Variable `gnark:",public"`
	Nu, Rmap, Rreg     frontend.Variable `gnark:",public"`
	// plot-verdict slots, checked against pi_cc by the aggregator
	PCm, PB, PIs []frontend.Variable `gnark:",public"`
	S            []Slot
}

func mk(n int) []frontend.Variable { return make([]frontend.Variable, n) }

// New allocates a circuit of shape p.
func New(p Params) *Circuit {
	c := &Circuit{P: p, PCm: mk(p.B), PB: mk(p.B), PIs: mk(p.B), S: make([]Slot, p.B)}
	for i := range c.S {
		s := &c.S[i]
		s.InNf, s.InQ, s.InG, s.InAct, s.InOmega, s.InB = mk(p.M), mk(p.M), mk(p.M), mk(p.M), mk(p.M), mk(p.M)
		s.Ts, s.TsAct = mk(p.K), mk(p.K)
		s.RegPath, s.LogSib, s.VerSib = mk(p.DR), mk(p.DL), mk(p.DV)
		s.Ops = make([]Op, p.U())
		for u := range s.Ops {
			s.Ops[u].Sib = mk(p.DS)
		}
	}
	return c
}

// Define implements C1-C5 for B records.
func (c *Circuit) Define(api frontend.API) error {
	p := c.P
	g := gad.New(api)
	ed, err := twistededwards.NewEdCurve(api, tedwards.BLS12_377)
	if err != nil {
		return err
	}
	N, Acc, VN, V, St, Cnt, Fl := c.N0, c.Acc0, c.VN0, c.V0, c.St0, c.Cnt0, c.Fl0
	bool_ := api.AssertIsBoolean
	for i := range c.S {
		s := &c.S[i]
		bool_(s.IsPlot)
		bool_(s.IsHarv)
		bool_(s.IsLot)
		real := api.Add(s.IsPlot, s.IsHarv, s.IsLot)
		bool_(real)
		signed := api.Add(s.IsHarv, s.IsLot)
		kind := api.Add(s.IsPlot, api.Mul(2, s.IsHarv), api.Mul(3, s.IsLot))
		api.AssertIsEqual(c.PIs[i], s.IsPlot)
		cm, b := c.PCm[i], c.PB[i]
		bool_(b)
		// plot slots expose cm, b; other slots must expose zeros
		api.AssertIsEqual(api.Mul(api.Sub(1, s.IsPlot), cm), 0)
		api.AssertIsEqual(api.Mul(api.Sub(1, s.IsPlot), b), 0)
		// a harvest names its plot through the same cm column of the witness
		hcm := s.Dds // harvest: Dds holds cm; lot: Dds holds the DDS reference
		pkh := g.Hash(s.Pub.A.X, s.Pub.A.Y)

		// ---- record hashes and message
		hPlot := g.Hash(1, cm, c.Nu, b)
		hHarv := g.Hash(2, hcm, s.W, s.Season, s.Nonce, s.Pub.A.X, s.Pub.A.Y)
		lotIn := []frontend.Variable{3, s.Dds}
		for t := 0; t < p.M; t++ {
			lotIn = append(lotIn, s.InNf[t], s.InQ[t], s.InG[t])
		}
		lotIn = append(lotIn, s.Ts...)
		lotIn = append(lotIn, s.QLot, s.Pub.A.X, s.Pub.A.Y)
		hLot := g.Hash(lotIn...)
		hRec := api.Add(api.Mul(s.IsPlot, hPlot), api.Mul(s.IsHarv, hHarv), api.Mul(s.IsLot, hLot))

		// ---- signature and registry (harvest, lot)
		h, _ := poseidon2.New(api)
		ok, err := eddsa.IsValid(ed, s.Sig, hRec, s.Pub, h)
		if err != nil {
			return err
		}
		api.AssertIsEqual(api.Mul(signed, api.Sub(1, ok)), 0)
		regLeaf := g.Hash(api.Mul(s.IsHarv, hcm), pkh, api.Mul(s.IsHarv, s.Cap))
		regRoot := g.Root(regLeaf, g.Bits(s.RegIdx, p.DR), s.RegPath)
		api.AssertIsEqual(api.Mul(signed, api.Sub(regRoot, c.Rreg)), 0)

		// ---- log append (real records)
		if !p.Abl.NoLCEA { // the ablation drops the log path entirely, so its cost is the mechanism's cost
			nb := g.Bits(N, p.DL)
			r0, r1 := g.Root2(0, hRec, nb, s.LogSib)
			api.AssertIsEqual(api.Mul(real, api.Sub(r0, Acc)), 0)
			Acc = api.Select(real, r1, Acc)
		}
		nf := g.Hash(hHarv, 1)
		N = api.Add(N, real)

		// ---- state accesses
		keys := make([]frontend.Variable, p.U())
		act := make([]frontend.Variable, p.U())
		kCache := g.Hash(tagCache, api.Add(cm, api.Mul(s.IsHarv, hcm)), c.Nu)
		kVol := g.Hash(tagVol, hcm, s.Season)
		kNfH := g.Hash(tagNf, nf)
		for u := 0; u < p.U(); u++ {
			var kl frontend.Variable = 0
			if u < p.M {
				kl = g.Hash(tagNf, s.InNf[u])
				bool_(s.InAct[u])
				api.AssertIsEqual(api.Mul(s.InAct[u], api.Sub(1, s.IsLot)), 0)
				if u+1 < p.M {
					api.AssertIsEqual(api.Mul(s.InAct[u+1], api.Sub(1, s.InAct[u])), 0)
				}
			}
			lotAct := frontend.Variable(0)
			if u < p.M {
				lotAct = s.InAct[u]
			}
			switch u {
			case 0:
				keys[u] = api.Add(api.Mul(api.Add(s.IsPlot, s.IsHarv), kCache), api.Mul(s.IsLot, kl))
				act[u] = real
			case 1:
				keys[u] = api.Add(api.Mul(s.IsHarv, kVol), api.Mul(s.IsLot, kl))
				act[u] = api.Add(s.IsHarv, lotAct)
			case 2:
				keys[u] = api.Add(api.Mul(s.IsHarv, kNfH), api.Mul(s.IsLot, kl))
				act[u] = api.Add(s.IsHarv, lotAct)
			default:
				keys[u] = api.Mul(s.IsLot, kl)
				act[u] = lotAct
			}
		}
		api.AssertIsEqual(api.Mul(s.IsLot, api.Sub(1, s.InAct[0])), 0)

		op := s.Ops
		for u := range op {
			bool_(op[u].Present)
		}
		// verdicts
		hb := api.Mul(op[0].Present, api.Sub(op[0].OldVal, 1))
		if p.Abl.NoC2 {
			hb = api.Add(hb, api.Sub(1, op[0].Present))
		}
		// cache entry values are 1 or 2
		api.AssertIsEqual(api.Mul(op[0].Present, api.Add(s.IsPlot, s.IsHarv), api.Sub(op[0].OldVal, 1), api.Sub(op[0].OldVal, 2)), 0)
		write := make([]frontend.Variable, p.U())
		write[0] = api.Add(s.IsPlot, s.IsLot)
		for u := 1; u < p.U(); u++ {
			write[u] = act[u]
		}
		// C1: plot writes b+1 if absent, keeps the entry otherwise
		api.AssertIsEqual(api.Mul(s.IsPlot, api.Sub(op[0].NewVal, api.Select(op[0].Present, op[0].OldVal, api.Add(b, 1)))), 0)
		// C2: volume and residual
		uOld := api.Mul(op[1].Present, op[1].OldVal)
		g.Geq0(api.Mul(s.IsHarv, s.W), qBits)
		api.AssertIsEqual(api.Mul(s.IsHarv, api.Sub(op[1].NewVal, api.Add(uOld, s.W))), 0)
		g.Geq0(api.Mul(s.IsHarv, api.Sub(s.Cap, op[1].NewVal)), qBits+2)
		api.AssertIsEqual(api.Mul(s.IsHarv, op[2].Present), 0)
		api.AssertIsEqual(api.Mul(s.IsHarv, api.Sub(op[2].NewVal, api.Add(api.Mul(2, s.W), hb))), 0)
		// C3, C4: lot inputs
		lotPass := frontend.Variable(1)
		var sumIn frontend.Variable = 0
		for t := 0; t < p.M; t++ {
			a := s.InAct[t]
			o := op[t]
			api.AssertIsEqual(api.Mul(a, api.Sub(1, o.Present)), 0)
			bool_(s.InB[t])
			g.Geq0(s.InOmega[t], qBits)
			g.Geq0(s.InQ[t], qBits)
			api.AssertIsEqual(api.Mul(a, api.Sub(o.OldVal, api.Add(api.Mul(2, s.InOmega[t]), s.InB[t]))), 0)
			g.Geq0(api.Mul(a, api.Sub(s.InOmega[t], s.InQ[t])), qBits)
			api.AssertIsEqual(api.Mul(a, api.Sub(o.NewVal, api.Sub(o.OldVal, api.Mul(2, s.InQ[t])))), 0)
			lotPass = api.Mul(lotPass, api.Select(a, s.InB[t], 1))
			// gamma lookup
			var gm frontend.Variable = 0
			var one frontend.Variable = 0
			for k, gv := range p.Gamma {
				e := api.IsZero(api.Sub(s.InG[t], k))
				gm = api.Add(gm, api.Mul(e, gv))
				one = api.Add(one, e)
			}
			api.AssertIsEqual(api.Mul(a, api.Sub(one, 1)), 0)
			sumIn = api.Add(sumIn, api.Mul(a, gm, s.InQ[t]))
		}
		api.AssertIsEqual(api.Mul(s.IsLot, api.Sub(api.Mul(1000, s.QLot), sumIn)), 0)
		// C5: timestamps of active events are non-decreasing
		for k := 0; k < p.K; k++ {
			bool_(s.TsAct[k])
			g.Geq0(s.Ts[k], 40)
			if k+1 < p.K {
				api.AssertIsEqual(api.Mul(s.TsAct[k+1], api.Sub(1, s.TsAct[k])), 0)
				bad := api.Mul(s.TsAct[k+1], g.Lt(s.Ts[k+1], s.Ts[k], 40))
				lotPass = api.Mul(lotPass, api.Sub(1, bad))
			}
		}
		// apply the accesses in order
		for u := 0; u < p.U() && !p.Abl.NoState; u++ {
			o := op[u]
			pos := g.KeyBits(keys[u], p.DS)
			leafOld := api.Mul(o.Present, g.Hash(keys[u], o.OldVal))
			leafNew := api.Select(write[u], g.Hash(keys[u], o.NewVal), leafOld)
			ro, rn := g.Root2(leafOld, leafNew, pos, o.Sib)
			api.AssertIsEqual(api.Mul(act[u], api.Sub(ro, St)), 0)
			St = api.Select(act[u], rn, St)
		}
		verdict := api.Add(api.Mul(s.IsPlot, b), api.Mul(s.IsHarv, hb), api.Mul(s.IsLot, lotPass))

		// ---- verdict tree (every slot, pads included)
		vleaf := g.Hash(kind, g.Hash(hRec, s.Zeta), verdict)
		v0, v1 := g.Root2(0, vleaf, g.Bits(VN, p.DV), s.VerSib)
		api.AssertIsEqual(v0, V)
		V, VN = v1, api.Add(VN, 1)
		Cnt = api.Add(Cnt, real)
		Fl = api.Add(Fl, api.Mul(real, api.Sub(1, verdict)))
	}
	if p.Abl.NoLCEA {
		Acc = c.Acc1
	}
	if p.Abl.NoState {
		St = c.St1
	}
	for _, e := range [][2]frontend.Variable{{N, c.N1}, {Acc, c.Acc1}, {VN, c.VN1}, {V, c.V1}, {St, c.St1}, {Cnt, c.Cnt1}, {Fl, c.Fl1}} {
		api.AssertIsEqual(e[0], e[1])
	}
	return nil
}
