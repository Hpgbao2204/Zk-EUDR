package dataset

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
)

// WriteArea writes map.bin and plots.jsonl in the format of scripts/prep_area.py.
func WriteArea(dir string, m *mapc.Map, plots []Plot) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(dir, "map.bin"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	w.WriteString("ZKMAP1\x00\x00")
	binary.Write(w, binary.LittleEndian, struct {
		T, NTX, NTY int32
		Ver         int64
	}{int32(m.T), int32(m.NTX), int32(m.NTY), m.Ver})
	n := m.W() * m.H()
	for layer := 0; layer < 2; layer++ {
		buf := make([]byte, (n+7)/8)
		for k := 0; k < n; k++ {
			i, j := int64(k%m.W()), int64(k/m.W())
			if (layer == 0 && m.F(i, j)) || (layer == 1 && m.L(i, j)) {
				buf[k/8] |= 1 << (k % 8)
			}
		}
		w.Write(buf)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	f.Close()
	g, err := os.Create(filepath.Join(dir, "plots.jsonl"))
	if err != nil {
		return err
	}
	defer g.Close()
	e := json.NewEncoder(g)
	for _, p := range plots {
		v := make([][2]int64, len(p.Poly))
		for i, q := range p.Poly {
			v[i] = [2]int64{q.X, q.Y}
		}
		if err := e.Encode(map[string]any{"v": v, "ha": p.Ha}); err != nil {
			return err
		}
	}
	return nil
}
