// Package wire is the JSON form of a registration, shared by the client, the
// chaincode, the block listener and the operator. Field elements are 0x-hex.
package wire

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
)

// In is one lot input.
type In struct {
	Nf    string `json:"nf"`
	Q     int64  `json:"q"`
	Gamma int    `json:"gamma"`
}

// Rec is one registration.
type Rec struct {
	Kind int `json:"kind"`
	// plot verdict
	Cm    string `json:"cm,omitempty"`
	B     int64  `json:"b,omitempty"`
	Class int    `json:"class,omitempty"`
	Proof string `json:"proof,omitempty"`
	// harvest
	W      int64  `json:"w,omitempty"`
	Season int64  `json:"season,omitempty"`
	Cap    int64  `json:"cap,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	// lot
	Dds  string  `json:"dds,omitempty"`
	In   []In    `json:"in,omitempty"`
	Ts   []int64 `json:"ts,omitempty"`
	QLot int64   `json:"qlot,omitempty"`
	// signer (harvest, lot)
	Ax      string   `json:"ax,omitempty"`
	Ay      string   `json:"ay,omitempty"`
	Sig     string   `json:"sig,omitempty"`
	RegIdx  int      `json:"reg_idx,omitempty"`
	RegPath []string `json:"reg_path,omitempty"`
}

// F encodes a field element.
func F(e fr.Element) string { b := e.Bytes(); return "0x" + hex.EncodeToString(b[:]) }

// P decodes a field element (canonical encodings only).
func P(s string) (fr.Element, error) {
	var e fr.Element
	v, ok := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if !ok || v.Cmp(fr.Modulus()) >= 0 {
		return e, fmt.Errorf("wire: bad field element %q", s)
	}
	e.SetBigInt(v)
	return e, nil
}

// Hex helpers.
func H(b []byte) string            { return "0x" + hex.EncodeToString(b) }
func UnH(s string) ([]byte, error) { return hex.DecodeString(strings.TrimPrefix(s, "0x")) }

// FromBatch encodes a batch record (proof and path are set by the caller).
func FromBatch(r *batch.Record) Rec {
	w := Rec{Kind: r.Kind}
	switch r.Kind {
	case batch.KindPlot:
		w.Cm, w.B = F(r.Cm), r.B
	case batch.KindHarvest:
		w.Cm, w.W, w.Season, w.Cap, w.Nonce = F(r.Cm), r.W, r.Season, r.Cap, F(r.Nonce)
	case batch.KindLot:
		w.Dds, w.Ts, w.QLot = F(r.Dds), r.Ts, r.QLot
		for _, in := range r.In {
			w.In = append(w.In, In{F(in.Nf), in.Q, in.Gamma})
		}
	}
	if r.Signer != nil {
		w.Ax, w.Ay, w.Sig, w.RegIdx = F(r.Signer.X), F(r.Signer.Y), H(r.Sig), r.RegIdx
	}
	return w
}

// ToBatch decodes into a batch record with a verification-only signer.
func (w *Rec) ToBatch() (*batch.Record, error) {
	r := &batch.Record{Kind: w.Kind, B: w.B, W: w.W, Season: w.Season, Cap: w.Cap, Ts: w.Ts, QLot: w.QLot, RegIdx: w.RegIdx}
	var err error
	dec := func(s string, dst *fr.Element) {
		if err == nil && s != "" {
			*dst, err = P(s)
		}
	}
	dec(w.Cm, &r.Cm)
	dec(w.Nonce, &r.Nonce)
	dec(w.Dds, &r.Dds)
	for _, in := range w.In {
		var nf fr.Element
		dec(in.Nf, &nf)
		r.In = append(r.In, batch.Input{Nf: nf, Q: in.Q, Gamma: in.Gamma})
	}
	if w.Ax != "" {
		var x, y fr.Element
		dec(w.Ax, &x)
		dec(w.Ay, &y)
		r.Signer = batch.KeyFromPoint(x, y)
		if err == nil {
			r.Sig, err = UnH(w.Sig)
		}
	}
	for _, s := range w.RegPath {
		var e fr.Element
		dec(s, &e)
		r.RegPath = append(r.RegPath, e)
	}
	return r, err
}
