package gad

import (
	"crypto/sha256"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

type shaC struct {
	In  []frontend.Variable
	Out []frontend.Variable
}

func (c *shaC) Define(api frontend.API) error {
	g := New(api)
	d := g.SHA256(c.In)
	for i := range d {
		api.AssertIsEqual(d[i], c.Out[i])
	}
	return nil
}

func bitsOf(b []byte) []frontend.Variable {
	var r []frontend.Variable
	for _, x := range b {
		for k := 7; k >= 0; k-- {
			r = append(r, (x>>k)&1)
		}
	}
	return r
}

func TestSHA256(t *testing.T) {
	for _, n := range []int{0, 3, 55, 56, 64, 100} {
		msg := make([]byte, n)
		for i := range msg {
			msg[i] = byte(i*7 + 3)
		}
		d := sha256.Sum256(msg)
		c := &shaC{In: make([]frontend.Variable, 8*n), Out: make([]frontend.Variable, 256)}
		a := &shaC{In: bitsOf(msg), Out: bitsOf(d[:])}
		if err := test.IsSolved(c, a, ecc.BN254.ScalarField()); err != nil {
			t.Fatalf("len %d: %v", n, err)
		}
	}
}
