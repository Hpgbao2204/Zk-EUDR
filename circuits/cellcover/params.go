// Package cellcover implements the relation R_cc: a plot polygon committed in cm
// and registered in R_reg receives verdict b against the map committed in R_map.
package cellcover

import "math/bits"

// Params fixes the shape of one circuit (a size class).
type Params struct {
	D         int64 // lattice units per cell
	T         int   // cells per tile side (row word length)
	NTX       int   // tiles per map row (fixes the leaf index formula)
	Vmax      int   // vertex slots
	Hmax      int   // row slots
	Kmax      int   // run slots per row (power of two)
	Cmax      int   // crossing slots per row (even)
	Pmax      int   // (edge, row) pair slots, at least sum_k r_k
	Rho       int   // row-word slots
	DepthMap  int   // depth of the map tree
	DepthReg  int   // depth of the registry tree
	CoordBits int   // bit length of lattice coordinates
	NoMapTree bool  // RQ3 ablation: row words are not opened against RMap
}

// Infinity encodes an unbounded tolerance.
const Infinity = (int64(1) << 40) - 1

func (p Params) limbs() int { return (p.T + 127) / 128 }
func (p Params) kBits() int { return bits.Len(uint(p.Kmax - 1)) }
func (p Params) wBits() int { return bits.Len(uint(p.Rho - 1)) }
