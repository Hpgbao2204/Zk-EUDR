package batch

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/twistededwards/eddsa"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/hash"
	"github.com/consensys/gnark/frontend"

	"github.com/Hpgbao2204/zk-eudr/internal/imt"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
	"github.com/Hpgbao2204/zk-eudr/internal/smt"
)

// Key is a role key (cooperative or trader).
type Key struct {
	Priv *eddsa.PrivateKey
	X, Y fr.Element
}

// NewKey draws a fresh key.
func NewKey() *Key {
	k, err := eddsa.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var x, y fr.Element
	x.Set(&k.PublicKey.A.X)
	y.Set(&k.PublicKey.A.Y)
	return &Key{Priv: k, X: x, Y: y}
}

// KeyFromBytes restores a key saved with Bytes.
func KeyFromBytes(b []byte) (*Key, error) {
	var k eddsa.PrivateKey
	if _, err := k.SetBytes(b); err != nil {
		return nil, err
	}
	var x, y fr.Element
	x.Set(&k.PublicKey.A.X)
	y.Set(&k.PublicKey.A.Y)
	return &Key{Priv: &k, X: x, Y: y}, nil
}

// Bytes serialises the private key.
func (k *Key) Bytes() []byte { return k.Priv.Bytes() }

// KeyFromPoint returns a verification-only key.
func KeyFromPoint(x, y fr.Element) *Key { return &Key{X: x, Y: y} }

// Pub is the eddsa public key.
func (k *Key) Pub() *eddsa.PublicKey {
	var p eddsa.PublicKey
	p.A.X.Set(&k.X)
	p.A.Y.Set(&k.Y)
	return &p
}

// Verify checks a signature on a field element.
func (k *Key) Verify(sig []byte, m fr.Element) bool {
	b := m.Bytes()
	ok, err := k.Pub().Verify(sig, b[:], hash.POSEIDON2_BLS12_377.New())
	return err == nil && ok
}

// PKH is the registry form of the key, H(Ax, Ay).
func (k *Key) PKH() fr.Element { return p2.Hash(k.X, k.Y) }

// Sign signs a field element.
func (k *Key) Sign(m fr.Element) []byte {
	b := m.Bytes()
	sig, err := k.Priv.Sign(b[:], hash.POSEIDON2_BLS12_377.New())
	if err != nil {
		panic(err)
	}
	return sig
}

// Input is one harvest consumed by a lot.
type Input struct {
	Nf    fr.Element
	Q     int64
	Gamma int
}

// Record is one registration of the log.
type Record struct {
	Kind int
	// plot
	Cm fr.Element
	B  int64
	// harvest (Cm, W, Season, Cap) / lot (Dds, In, Ts, QLot)
	W, Season, Cap int64
	Nonce          fr.Element // harvest: chosen by the cooperative, makes nf unique
	Dds            fr.Element
	In             []Input
	Ts             []int64
	QLot           int64
	Signer         *Key
	RegIdx         int
	RegPath        []fr.Element // optional: registry path carried by the record
	Sig            []byte
}

// Hash is the log leaf of the record.
func (p Params) Hash(r *Record, nu fr.Element) fr.Element {
	switch r.Kind {
	case KindPlot:
		return p2.Hash(p2.E(1), r.Cm, nu, p2.E(r.B))
	case KindHarvest:
		return p2.Hash(p2.E(2), r.Cm, p2.E(r.W), p2.E(r.Season), r.Nonce, r.Signer.X, r.Signer.Y)
	case KindLot:
		xs := []fr.Element{p2.E(3), r.Dds}
		for t := 0; t < p.M; t++ {
			var in Input
			if t < len(r.In) {
				in = r.In[t]
			}
			xs = append(xs, in.Nf, p2.E(in.Q), p2.E(int64(in.Gamma)))
		}
		for k := 0; k < p.K; k++ {
			var ts int64
			if k < len(r.Ts) {
				ts = r.Ts[k]
			}
			xs = append(xs, p2.E(ts))
		}
		xs = append(xs, p2.E(r.QLot), r.Signer.X, r.Signer.Y)
		return p2.Hash(xs...)
	}
	return fr.Element{}
}

// State is the operator's copy of everything a batch leaf chains.
type State struct {
	P        Params
	St       *smt.Tree
	Log, Ver *imt.Tree
	Nu, Rmap fr.Element
	Reg      *p2.Tree // optional when records carry their registry paths
	RegRoot  fr.Element
	Cnt, Fl  int64
	// Permissive skips the validity checks the chaincode enforces, so that
	// attack witnesses can be built (RQ3 only).
	Permissive bool
	// SaltKeys, if set, derives the salt of a record's verdict leaf as
	// zeta = H(k, n) from the key k of the record's signer (by key hash) and
	// its log position n, so that the signer's cooperative can open its own
	// verdicts without the operator. Records of other signers get random salts.
	SaltKeys map[fr.Element]fr.Element
	dummy    *Key
	dummySig []byte
}

// SaltPRF derives the verdict-leaf salt of the record at log position n
// (1-based) from a cooperative's salt key.
func SaltPRF(k fr.Element, n int64) fr.Element { return p2.Hash(p2.E(4), k, p2.E(n)) }

// NewState starts an empty log and state.
func NewState(p Params, nu, rmap fr.Element, reg *p2.Tree) *State {
	d := NewKey()
	st := &State{P: p, St: smt.New(p.DS), Log: imt.New(p.DL), Ver: imt.New(p.DV), Nu: nu, Rmap: rmap, Reg: reg,
		dummy: d, dummySig: d.Sign(fr.Element{})}
	if reg != nil {
		st.RegRoot = reg.Root()
	}
	return st
}

func kCache(cm, nu fr.Element) fr.Element    { return p2.Hash(p2.E(tagCache), cm, nu) }
func kVol(cm fr.Element, s int64) fr.Element { return p2.Hash(p2.E(tagVol), cm, p2.E(s)) }
func kNf(nf fr.Element) fr.Element           { return p2.Hash(p2.E(tagNf), nf) }

// Nf is the nullifier of a harvest, H(H(record), 1). The nonce in the record
// makes it unique, so the chaincode can check freshness at endorsement.
func (p Params) Nf(r *Record) fr.Element {
	return p2.Hash(p.Hash(r, fr.Element{}), p2.E(1))
}

func fe(e fr.Element) frontend.Variable { var b big.Int; e.BigInt(&b); return &b }
func feSlice(es []fr.Element) []frontend.Variable {
	v := make([]frontend.Variable, len(es))
	for i := range es {
		v[i] = fe(es[i])
	}
	return v
}
func zeros(n int) []frontend.Variable {
	v := make([]frontend.Variable, n)
	for i := range v {
		v[i] = 0
	}
	return v
}

func val(o smt.Op) (int64, bool) {
	if !o.Present {
		return 0, false
	}
	var b big.Int
	o.OldVal.BigInt(&b)
	return b.Int64(), true
}

func assignOp(o smt.Op, ds int) Op {
	pres := 0
	if o.Present {
		pres = 1
	}
	nv := o.NewVal
	if !o.Write {
		nv = o.OldVal
	}
	return Op{Present: pres, OldVal: fe(o.OldVal), NewVal: fe(nv), Sib: feSlice(o.Siblings)}
}

// ErrInvalid marks a record the chaincode would have rejected.
var ErrInvalid = errors.New("batch: invalid record")

// Apply processes one record (nil = pad) and returns its slot assignment,
// public plot columns and verdict.
func (st *State) Apply(r *Record) (Slot, [3]frontend.Variable, int64, error) {
	p := st.P
	s := Slot{IsPlot: 0, IsHarv: 0, IsLot: 0, W: 0, Season: 0, Cap: 0, Dds: 0, Nonce: 0, QLot: 0, RegIdx: 0,
		InNf: zeros(p.M), InQ: zeros(p.M), InG: zeros(p.M), InAct: zeros(p.M), InOmega: zeros(p.M), InB: zeros(p.M),
		Ts: zeros(p.K), TsAct: zeros(p.K), RegPath: zeros(p.DR), LogSib: zeros(p.DL), Ops: make([]Op, p.U())}
	pub := [3]frontend.Variable{0, 0, 0}
	ops := make([]smt.Op, p.U())
	for u := range ops {
		ops[u] = smt.Op{Siblings: make([]fr.Element, p.DS)}
	}
	signer, sig := st.dummy, st.dummySig
	var hRec fr.Element
	kind := 0
	var verdict int64
	if r != nil {
		kind = r.Kind
		hRec = p.Hash(r, st.Nu)
	}
	var err error
	switch kind {
	case KindPlot:
		s.IsPlot = 1
		pub = [3]frontend.Variable{fe(r.Cm), r.B, 1}
		k := kCache(r.Cm, st.Nu)
		cur, present := st.St.Get(k)
		nv := p2.E(r.B + 1)
		if present {
			nv = cur
		}
		if ops[0], err = st.St.Update(k, nv); err != nil {
			return s, pub, 0, err
		}
		verdict = r.B
	case KindHarvest:
		s.IsHarv, s.W, s.Season, s.Cap, s.Dds, s.Nonce = 1, r.W, r.Season, r.Cap, fe(r.Cm), fe(r.Nonce)
		signer, sig = r.Signer, r.Sig
		if ops[0], err = st.St.Read(kCache(r.Cm, st.Nu)); err != nil {
			return s, pub, 0, err
		}
		hb, ok := val(ops[0])
		if ok {
			hb--
		} else if p.Abl.NoC2 {
			hb = 1
		}
		verdict = hb
		kv := kVol(r.Cm, r.Season)
		u, _ := st.St.Get(kv)
		var ub big.Int
		u.BigInt(&ub)
		if ub.Int64()+r.W > r.Cap && !st.Permissive {
			return s, pub, 0, fmt.Errorf("%w: harvest exceeds capacity", ErrInvalid)
		}
		if ops[1], err = st.St.Update(kv, p2.E(ub.Int64()+r.W)); err != nil {
			return s, pub, 0, err
		}
		nf := p.Nf(r)
		if _, pres := st.St.Get(kNf(nf)); pres && !st.Permissive {
			return s, pub, 0, fmt.Errorf("%w: nullifier exists", ErrInvalid)
		}
		if ops[2], err = st.St.Update(kNf(nf), p2.E(2*r.W+hb)); err != nil {
			return s, pub, 0, err
		}
	case KindLot:
		s.IsLot, s.Dds, s.QLot = 1, fe(r.Dds), r.QLot
		signer, sig = r.Signer, r.Sig
		if len(r.In) == 0 || len(r.In) > p.M || len(r.Ts) > p.K {
			return s, pub, 0, fmt.Errorf("%w: lot shape", ErrInvalid)
		}
		pass := int64(1)
		var sum int64
		for t, in := range r.In {
			v, ok := st.St.Get(kNf(in.Nf))
			if !ok {
				return s, pub, 0, fmt.Errorf("%w: unknown harvest", ErrInvalid)
			}
			var vb big.Int
			v.BigInt(&vb)
			om, hb := vb.Int64()/2, vb.Int64()%2
			if om < in.Q && !st.Permissive {
				return s, pub, 0, fmt.Errorf("%w: over-consumption", ErrInvalid)
			}
			if ops[t], err = st.St.Update(kNf(in.Nf), p2.E(vb.Int64()-2*in.Q)); err != nil {
				return s, pub, 0, err
			}
			s.InNf[t], s.InQ[t], s.InG[t], s.InAct[t], s.InOmega[t], s.InB[t] = fe(in.Nf), in.Q, in.Gamma, 1, om, hb
			pass &= hb
			sum += p.Gamma[in.Gamma] * in.Q
		}
		if sum != 1000*r.QLot && !st.Permissive {
			return s, pub, 0, fmt.Errorf("%w: mass balance", ErrInvalid)
		}
		for k, ts := range r.Ts {
			s.Ts[k], s.TsAct[k] = ts, 1
			if k > 0 && ts < r.Ts[k-1] {
				pass = 0
			}
		}
		verdict = pass
	}
	for u := range ops {
		s.Ops[u] = assignOp(ops[u], p.DS)
	}
	// signature, registry
	if kind == KindHarvest || kind == KindLot {
		ok, _ := signerVerify(signer, sig, hRec)
		if !ok {
			return s, pub, 0, fmt.Errorf("%w: signature", ErrInvalid)
		}
		s.RegIdx = r.RegIdx
		path := r.RegPath
		if path == nil {
			path = st.Reg.Path(r.RegIdx)
		}
		s.RegPath = feSlice(path)
	}
	s.Pub.Assign(tedwards.BLS12_377, pubBytes(signer))
	s.Sig.Assign(tedwards.BLS12_377, sig)
	// log
	if kind != KindPad {
		s.LogSib = feSlice(st.Log.Append(hRec))
		st.Cnt++
		if verdict == 0 {
			st.Fl++
		}
	}
	var zeta fr.Element
	if k, ok := st.SaltKeys[signer.PKH()]; ok && kind != KindPad {
		zeta = SaltPRF(k, st.Cnt)
	} else {
		zeta.SetRandom()
	}
	s.Zeta = fe(zeta)
	vleaf := p2.Hash(p2.E(int64(kind)), p2.Hash(hRec, zeta), p2.E(verdict))
	s.VerSib = feSlice(st.Ver.Append(vleaf))
	return s, pub, verdict, nil
}

func pubBytes(k *Key) []byte { return k.Pub().Bytes() }

func signerVerify(k *Key, sig []byte, m fr.Element) (bool, error) { return k.Verify(sig, m), nil }

// ForgeCache writes a cache entry no plot-verdict record created (RQ3 only).
func (st *State) ForgeCache(cm fr.Element, b int64) {
	if _, err := st.St.Update(kCache(cm, st.Nu), p2.E(b+1)); err != nil {
		panic(err)
	}
}

// Snapshot is the chained part of the statement.
type Snapshot struct {
	N, VN      uint64
	Acc, V, St fr.Element
	Cnt, Fl    int64
}

// Snap returns the current chained values.
func (st *State) Snap() Snapshot {
	return Snapshot{N: st.Log.N, VN: st.Ver.N, Acc: st.Log.Root(), V: st.Ver.Root(), St: st.St.Root(), Cnt: st.Cnt, Fl: st.Fl}
}

// Prove-side assembly of one batch: recs has at most B records, the rest are pads.
func (st *State) Batch(recs []*Record) (*Circuit, Snapshot, Snapshot, error) {
	p := st.P
	if len(recs) > p.B {
		return nil, Snapshot{}, Snapshot{}, fmt.Errorf("batch: %d records > B=%d", len(recs), p.B)
	}
	c := New(p)
	s0 := st.Snap()
	for i := 0; i < p.B; i++ {
		var r *Record
		if i < len(recs) {
			r = recs[i]
		}
		slot, pub, _, err := st.Apply(r)
		if err != nil {
			return nil, s0, s0, fmt.Errorf("record %d: %w", i, err)
		}
		c.S[i] = slot
		c.PCm[i], c.PB[i], c.PIs[i] = pub[0], pub[1], pub[2]
	}
	s1 := st.Snap()
	c.N0, c.N1, c.VN0, c.VN1 = s0.N, s1.N, s0.VN, s1.VN
	c.Acc0, c.Acc1, c.V0, c.V1, c.St0, c.St1 = fe(s0.Acc), fe(s1.Acc), fe(s0.V), fe(s1.V), fe(s0.St), fe(s1.St)
	c.Cnt0, c.Cnt1, c.Fl0, c.Fl1 = s0.Cnt, s1.Cnt, s0.Fl, s1.Fl
	c.Nu, c.Rmap, c.Rreg = fe(st.Nu), fe(st.Rmap), fe(st.RegRoot)
	return c, s0, s1, nil
}
