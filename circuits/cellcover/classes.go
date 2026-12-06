package cellcover

import (
	"fmt"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
)

// Map constants of a 1x1 degree study area on the GFC2020 grid.
const (
	AreaD        = 1024
	AreaT        = 256
	AreaNTX      = 44
	AreaDepthMap = 19
	RegDepth     = 20
)

// Classes is the ladder of size classes; a plot uses the smallest that fits.
var Classes = []Params{
	cls(16, 24, 4, 4, 64, 24),
	cls(32, 48, 4, 4, 128, 48),
	cls(64, 96, 8, 8, 256, 96),
	cls(128, 192, 8, 8, 512, 192),
	cls(256, 384, 16, 16, 1024, 384),
	cls(512, 768, 16, 16, 2048, 768),
}

func cls(v, h, k, c, pm, rho int) Params {
	return Params{D: AreaD, T: AreaT, NTX: AreaNTX, Vmax: v, Hmax: h, Kmax: k, Cmax: c, Pmax: pm, Rho: rho,
		DepthMap: AreaDepthMap, DepthReg: RegDepth, CoordBits: 32}
}

// Name of a class.
func (p Params) Name() string {
	return fmt.Sprintf("v%d-h%d-k%d-c%d-p%d-w%d", p.Vmax, p.Hmax, p.Kmax, p.Cmax, p.Pmax, p.Rho)
}

// Fits reports whether a plot of shape s fits p (the window needs one spare row).
func (p Params) Fits(s geom.Shape) bool {
	return s.V <= p.Vmax && s.Rows+1 <= p.Hmax && s.MaxRuns <= p.Kmax && s.MaxCross <= p.Cmax &&
		s.SumR <= p.Pmax && s.Words <= p.Rho
}

// ClassFor returns the index of the smallest class that fits, or -1.
func ClassFor(s geom.Shape) int {
	for i, p := range Classes {
		if p.Fits(s) {
			return i
		}
	}
	return -1
}
