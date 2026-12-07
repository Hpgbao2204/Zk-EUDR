// Package keys stores and loads constraint systems and Groth16 keys.
package keys

import (
	"bufio"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
)

type rawWriter interface {
	WriteRawTo(io.Writer) (int64, error)
}

// Save writes v to path (raw encoding when available).
func Save(path string, v io.WriterTo) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	if r, ok := v.(rawWriter); ok {
		_, err = r.WriteRawTo(w)
	} else {
		_, err = v.WriteTo(w)
	}
	if err != nil {
		return err
	}
	return w.Flush()
}

type unsafeReader interface {
	UnsafeReadFrom(io.Reader) (int64, error)
}

// Load reads v from path (unchecked raw decoding when available).
func Load(path string, v io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	if u, ok := v.(unsafeReader); ok {
		_, err = u.UnsafeReadFrom(r)
	} else {
		_, err = v.ReadFrom(r)
	}
	return err
}

// Groth16 is a compiled circuit with its keys.
type Groth16 struct {
	CS constraint.ConstraintSystem
	PK groth16.ProvingKey
	VK groth16.VerifyingKey
}

// Exists reports whether dir holds a full key set.
func Exists(dir string) bool {
	for _, n := range []string{"groth16.ccs", "groth16.pk", "groth16.vk"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			return false
		}
	}
	return true
}

// SaveGroth16 writes ccs, pk, vk into dir.
func SaveGroth16(dir string, g *Groth16) error {
	for n, v := range map[string]io.WriterTo{"groth16.ccs": g.CS, "groth16.pk": g.PK, "groth16.vk": g.VK} {
		if err := Save(filepath.Join(dir, n), v); err != nil {
			return err
		}
	}
	return nil
}

// LoadGroth16 reads a key set; withPK=false skips the proving key.
func LoadGroth16(dir string, curve ecc.ID, withPK bool) (*Groth16, error) {
	g := &Groth16{CS: groth16.NewCS(curve), VK: groth16.NewVerifyingKey(curve)}
	if err := Load(filepath.Join(dir, "groth16.ccs"), g.CS); err != nil {
		return nil, err
	}
	if err := Load(filepath.Join(dir, "groth16.vk"), g.VK); err != nil {
		return nil, err
	}
	if withPK {
		g.PK = groth16.NewProvingKey(curve)
		if err := Load(filepath.Join(dir, "groth16.pk"), g.PK); err != nil {
			return nil, err
		}
	}
	return g, nil
}
