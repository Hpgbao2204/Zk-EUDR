// Package dataset reads the prepared study areas (map.bin, plots.jsonl).
package dataset

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/mapc"
)

// LoadMap reads map.bin written by scripts/prep_area.py.
func LoadMap(dir string) (*mapc.Map, error) {
	f, err := os.Open(filepath.Join(dir, "map.bin"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(r, magic); err != nil || string(magic[:6]) != "ZKMAP1" {
		return nil, fmt.Errorf("dataset: bad map header")
	}
	var hdr struct {
		T, NTX, NTY int32
		Ver         int64
	}
	if err := binary.Read(r, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}
	m := mapc.New(int(hdr.T), int(hdr.NTX), int(hdr.NTY), hdr.Ver)
	n := m.W() * m.H()
	for layer := 0; layer < 2; layer++ {
		buf := make([]byte, (n+7)/8)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		for k := 0; k < n; k++ {
			if buf[k/8]>>(k%8)&1 == 1 {
				i, j := int64(k%m.W()), int64(k/m.W())
				if layer == 0 {
					m.SetF(i, j, true)
				} else {
					m.SetL(i, j, true)
				}
			}
		}
	}
	return m, nil
}

// Plot is one prepared polygon.
type Plot struct {
	Index int
	Poly  geom.Poly
	Ha    float64
}

// LoadPlots reads plots.jsonl.
func LoadPlots(dir string, limit int) ([]Plot, error) {
	f, err := os.Open(filepath.Join(dir, "plots.jsonl"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	var out []Plot
	for sc.Scan() {
		var rec struct {
			V  [][2]int64 `json:"v"`
			Ha float64    `json:"ha"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return nil, err
		}
		p := make(geom.Poly, len(rec.V))
		for i, v := range rec.V {
			p[i] = geom.Pt{X: v[0], Y: v[1]}
		}
		out = append(out, Plot{Index: len(out), Poly: p, Ha: rec.Ha})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, sc.Err()
}
