// Package mapc commits a forest map (layers F and L) as a Merkle tree over
// row words: one leaf per tile row, H(tx, ty, y, ver, F limbs..., L limbs...).
package mapc

import (
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"

	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// LimbBits is the number of map bits packed in one field element.
const LimbBits = 128

// Map is a raster of W x H cells split into tiles of T x T cells.
type Map struct {
	T, NTX, NTY int
	Ver         int64
	f, l        []uint64 // bitsets, row-major over NTX*T x NTY*T cells
	w           int
}

// New returns an empty map with ntx x nty tiles.
func New(T, ntx, nty int, ver int64) *Map {
	w := ntx * T
	h := nty * T
	n := (w*h + 63) / 64
	return &Map{T: T, NTX: ntx, NTY: nty, Ver: ver, f: make([]uint64, n), l: make([]uint64, n), w: w}
}

func (m *Map) W() int { return m.NTX * m.T }
func (m *Map) H() int { return m.NTY * m.T }

func (m *Map) idx(i, j int64) (int, bool) {
	if i < 0 || j < 0 || int(i) >= m.W() || int(j) >= m.H() {
		return 0, false
	}
	return int(j)*m.w + int(i), true
}

func (m *Map) SetF(i, j int64, v bool) { set(m.f, m, i, j, v) }
func (m *Map) SetL(i, j int64, v bool) { set(m.l, m, i, j, v) }
func (m *Map) F(i, j int64) bool        { return get(m.f, m, i, j) }
func (m *Map) L(i, j int64) bool        { return get(m.l, m, i, j) }

func set(b []uint64, m *Map, i, j int64, v bool) {
	k, ok := m.idx(i, j)
	if !ok {
		return
	}
	if v {
		b[k/64] |= 1 << (k % 64)
	} else {
		b[k/64] &^= 1 << (k % 64)
	}
}
func get(b []uint64, m *Map, i, j int64) bool {
	k, ok := m.idx(i, j)
	if !ok {
		return false
	}
	return b[k/64]>>(k%64)&1 == 1
}

// Limbs is the number of field elements per layer per row word.
func (m *Map) Limbs() int { return (m.T + LimbBits - 1) / LimbBits }

// Word returns the limbs of a layer for tile (tx, ty), row y in the tile.
// Bit u of the word (cell tx*T+u) is bit u%128 of limb u/128.
func (m *Map) Word(layerF bool, tx, ty, y int) []*big.Int {
	out := make([]*big.Int, m.Limbs())
	for k := range out {
		out[k] = new(big.Int)
	}
	j := int64(ty*m.T + y)
	for u := 0; u < m.T; u++ {
		i := int64(tx*m.T + u)
		var v bool
		if layerF {
			v = m.F(i, j)
		} else {
			v = m.L(i, j)
		}
		if v {
			out[u/LimbBits].SetBit(out[u/LimbBits], u%LimbBits, 1)
		}
	}
	return out
}

// LeafIndex is the position of a row word in the tree.
func (m *Map) LeafIndex(tx, ty, y int) int { return (ty*m.NTX+tx)*m.T + y }

// Depth of the tree.
func (m *Map) Depth() int {
	n := m.NTX * m.NTY * m.T
	return bits.Len(uint(n - 1))
}

// Leaf hashes a row word.
func (m *Map) Leaf(tx, ty, y int) fr.Element {
	xs := []fr.Element{p2.E(int64(tx)), p2.E(int64(ty)), p2.E(int64(y)), p2.E(m.Ver)}
	for _, b := range m.Word(true, tx, ty, y) {
		xs = append(xs, p2.B(b))
	}
	for _, b := range m.Word(false, tx, ty, y) {
		xs = append(xs, p2.B(b))
	}
	return p2.Hash(xs...)
}

// Commit builds the Merkle tree over all row words.
func (m *Map) Commit() *p2.Tree {
	leaves := make([]fr.Element, m.NTX*m.NTY*m.T)
	for ty := 0; ty < m.NTY; ty++ {
		for tx := 0; tx < m.NTX; tx++ {
			for y := 0; y < m.T; y++ {
				leaves[m.LeafIndex(tx, ty, y)] = m.Leaf(tx, ty, y)
			}
		}
	}
	return p2.NewTree(leaves, m.Depth())
}
