// Package batch is the batch-leaf relation R_b: B consecutive log records are
// appended to the registration log, processed with checks C1-C5 against the
// volume state, and each emits one leaf of the verdict tree.
package batch

import (
	"os"
	"strconv"
)

// Record kinds.
const (
	KindPad     = 0
	KindPlot    = 1
	KindHarvest = 2
	KindLot     = 3
)

// Params fixes the shape of a batch leaf.
type Params struct {
	B     int     // records per batch
	M     int     // max harvest inputs per lot
	K     int     // max EPCIS events per lot
	DS    int     // state tree depth
	DL    int     // log tree depth
	DV    int     // verdict tree depth
	DR    int     // registry depth
	Gamma []int64 // conversion factors in per mille, fixed in the relation
	Abl   Ablation
}

// Ablation switches off parts of the relation (RQ3 only).
type Ablation struct {
	NoLCEA  bool // the log tree is not bound: the operator picks the records
	NoState bool // state accesses are not bound to the state root
	NoC2    bool // a harvest without a cached plot verdict passes
}

// Default parameters. The state depth is 64 unless ZKEUDR_STATE_DEPTH sets it
// (up to 128, recommended above about a million state keys); keys must be set
// up again after a change.
func Default(b int) Params {
	ds := 64
	if v, err := strconv.Atoi(os.Getenv("ZKEUDR_STATE_DEPTH")); err == nil && v >= 16 && v <= 128 {
		ds = v
	}
	return Params{B: b, M: 4, K: 4, DS: ds, DL: 32, DV: 32, DR: 20, Gamma: []int64{1000, 800, 500, 250}}
}

// U is the number of state accesses per record slot.
func (p Params) U() int {
	if p.M > 3 {
		return p.M
	}
	return 3
}

// value encodings in the state tree
//
//	cache  H(1, cm, nu)  -> b + 1
//	volume H(2, cm, sig) -> u
//	resid  H(3, nf)      -> 2*omega + b
const (
	tagCache = 1
	tagVol   = 2
	tagNf    = 3
	qBits    = 60 // quantities are below 2^60
)
