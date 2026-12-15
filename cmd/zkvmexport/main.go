// Command zkvmexport writes the inputs of the zkVM baseline (zkvm/ccvm): for
// the same plots that provebench selects per size class, one JSON file per
// plot with the polygon, a registry path and the row words its cover touches,
// all authenticated by SHA-256 Merkle trees (the hash a zkVM accelerates).
// The files contain plot coordinates: keep them on the machine that holds
// the registry data.
//
// usage: go run ./cmd/zkvmexport -area data/areas/es -class 2 -n 20 -out build/zkvm/es/c2
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
)

type H [32]byte

func (h H) MarshalJSON() ([]byte, error) { // serde [u8; 32] = array of 32 numbers
	a := make([]int, 32)
	for i, b := range h {
		a[i] = int(b)
	}
	return json.Marshal(a)
}

type Word struct {
	Tx   uint32   `json:"tx"`
	Ty   uint32   `json:"ty"`
	Y    uint32   `json:"y"`
	F    []uint64 `json:"f"`
	L    []uint64 `json:"l"`
	Path []H      `json:"path"`
}

type Input struct {
	D       int64      `json:"d"`
	T       uint32     `json:"t"`
	NTX     uint32     `json:"ntx"`
	MapVer  uint64     `json:"map_ver"`
	Kappa   int64      `json:"kappa"`
	KappaL  int64      `json:"kappa_l"`
	Verts   [][2]int64 `json:"verts"`
	Salt    H          `json:"salt"`
	Pk      H          `json:"pk"`
	Cap     uint64     `json:"cap"`
	RegIdx  uint32     `json:"reg_idx"`
	RegPath []H        `json:"reg_path"`
	RegRoot H          `json:"reg_root"`
	MapRoot H          `json:"map_root"`
	Words   []Word     `json:"words"`
}

func h2(a, b H) H {
	s := sha256.New()
	s.Write(a[:])
	s.Write(b[:])
	var o H
	copy(o[:], s.Sum(nil))
	return o
}

func le32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }
func le64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }

func rowBits(m *mapc.Map, loss bool, tx, ty, y int) []uint64 {
	w := make([]uint64, (m.T+63)/64)
	for b := 0; b < m.T; b++ {
		i, j := int64(tx*m.T+b), int64(ty*m.T+y)
		v := m.F(i, j)
		if loss {
			v = m.L(i, j)
		}
		if v {
			w[b/64] |= 1 << uint(b%64)
		}
	}
	return w
}

func wordLeaf(tx, ty, y uint32, ver uint64, f, l []uint64) H {
	s := sha256.New()
	s.Write([]byte("row"))
	s.Write(le32(tx))
	s.Write(le32(ty))
	s.Write(le32(y))
	s.Write(le64(ver))
	for _, v := range f {
		s.Write(le64(v))
	}
	for _, v := range l {
		s.Write(le64(v))
	}
	var o H
	copy(o[:], s.Sum(nil))
	return o
}

// tree keeps every level so that paths are cheap
type tree struct{ lv [][]H }

func build(leaves []H) *tree {
	n := 1
	for n < len(leaves) {
		n <<= 1
	}
	l0 := make([]H, n)
	copy(l0, leaves)
	t := &tree{lv: [][]H{l0}}
	for len(t.lv[len(t.lv)-1]) > 1 {
		p := t.lv[len(t.lv)-1]
		q := make([]H, len(p)/2)
		for i := range q {
			q[i] = h2(p[2*i], p[2*i+1])
		}
		t.lv = append(t.lv, q)
	}
	return t
}
func (t *tree) root() H { return t.lv[len(t.lv)-1][0] }
func (t *tree) path(i int) []H {
	var o []H
	for l := 0; l < len(t.lv)-1; l++ {
		o = append(o, t.lv[l][i^1])
		i >>= 1
	}
	return o
}

func main() {
	area := flag.String("area", "", "prepared area dir")
	ci := flag.Int("class", 0, "size class")
	n := flag.Int("n", 20, "plots")
	out := flag.String("out", "", "output dir")
	kappa := flag.Int64("kappa", 0, "forest tolerance (-1 none)")
	kappaL := flag.Int64("kappaL", -1, "loss tolerance (-1 none)")
	regDepth := flag.Int("regdepth", 20, "registry depth")
	flag.Parse()
	p := cellcover.Classes[*ci]
	m, err := dataset.LoadMap(*area)
	if err != nil {
		log.Fatal(err)
	}
	plots, err := dataset.LoadPlots(*area, 0)
	if err != nil {
		log.Fatal(err)
	}
	var sel []dataset.Plot
	for _, pl := range plots {
		if cellcover.ClassFor(geom.ShapeOf(pl.Poly, p.D, int64(p.T))) == *ci {
			sel = append(sel, pl)
			if len(sel) == *n {
				break
			}
		}
	}
	log.Printf("%d plots in class %d; hashing the map", len(sel), *ci)
	ver := uint64(m.Ver)
	leaves := make([]H, m.NTX*m.NTY*m.T)
	for ty := 0; ty < m.NTY; ty++ {
		for tx := 0; tx < m.NTX; tx++ {
			for y := 0; y < m.T; y++ {
				leaves[(ty*m.NTX+tx)*m.T+y] = wordLeaf(uint32(tx), uint32(ty), uint32(y), ver, rowBits(m, false, tx, ty, y), rowBits(m, true, tx, ty, y))
			}
		}
	}
	mt := build(leaves)
	// registry: zero leaves except the plot's own
	zero := make([]H, *regDepth+1)
	for l := 1; l <= *regDepth; l++ {
		zero[l] = h2(zero[l-1], zero[l-1])
	}
	os.MkdirAll(*out, 0o755)
	for i, pl := range sel {
		in := Input{D: p.D, T: uint32(m.T), NTX: uint32(m.NTX), MapVer: ver, Kappa: *kappa, KappaL: *kappaL, Cap: 1000, MapRoot: mt.root()}
		for _, v := range pl.Poly {
			in.Verts = append(in.Verts, [2]int64{v.X, v.Y})
		}
		binary.LittleEndian.PutUint64(in.Salt[:], uint64(7919*i+13))
		in.Pk[0] = 42
		in.RegIdx = uint32(i)
		// commitment and registry leaf, as in ccvm-lib
		s := sha256.New()
		s.Write(in.Salt[:])
		for _, v := range in.Verts {
			s.Write(le64(uint64(v[0])))
			s.Write(le64(uint64(v[1])))
		}
		var cm H
		copy(cm[:], s.Sum(nil))
		s = sha256.New()
		s.Write([]byte("reg"))
		s.Write(cm[:])
		s.Write(in.Pk[:])
		s.Write(le64(in.Cap))
		var leaf H
		copy(leaf[:], s.Sum(nil))
		cur, idx := leaf, i
		for l := 0; l < *regDepth; l++ {
			in.RegPath = append(in.RegPath, zero[l])
			if idx&1 == 0 {
				cur = h2(cur, zero[l])
			} else {
				cur = h2(zero[l], cur)
			}
			idx >>= 1
		}
		in.RegRoot = cur
		// row words that the cover touches
		c := geom.ComputeCover(pl.Poly, p.D)
		seen := map[[3]int]bool{}
		for r, row := range c.Runs(int64(m.T)) {
			j := int(c.J0) + r
			for _, iv := range row {
				k := [3]int{int(iv.Lo) / m.T, j / m.T, j % m.T}
				if seen[k] {
					continue
				}
				seen[k] = true
				tx, ty, y := k[0], k[1], k[2]
				in.Words = append(in.Words, Word{Tx: uint32(tx), Ty: uint32(ty), Y: uint32(y),
					F: rowBits(m, false, tx, ty, y), L: rowBits(m, true, tx, ty, y), Path: mt.path((ty*m.NTX+tx)*m.T + y)})
			}
		}
		js, _ := json.Marshal(in)
		if err := os.WriteFile(filepath.Join(*out, fmt.Sprintf("%06d.json", pl.Index)), js, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	log.Printf("wrote %d inputs to %s", len(sel), *out)
}
