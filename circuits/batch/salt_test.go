package batch

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/test"

	"github.com/Hpgbao2204/zk-eudr/internal/p2"
)

// TestSaltPRF: with a cooperative salt key, the salt of each verdict leaf of a
// record signed by that cooperative is H(4, k, n) for its log position n, so the
// cooperative can recompute it and open its own verdicts; records of other
// signers keep random salts, and the relation is satisfied either way.
func TestSaltPRF(t *testing.T) {
	w := newWorld(t)
	k := p2.E(31337)
	w.st.SaltKeys = map[fr.Element]fr.Element{w.coop.PKH(): k}
	hA := w.harvest(w.cmA, 0, 100)
	c, _, _, err := w.st.Batch([]*Record{hA, w.harvest(w.cmB, 1, 80)})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.IsSolved(New(w.p), c, ecc.BLS12_377.ScalarField()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		want := SaltPRF(k, int64(i+1))
		var wb big.Int
		want.BigInt(&wb)
		got, ok := c.S[i].Zeta.(*big.Int)
		if !ok || got.Cmp(&wb) != 0 {
			t.Fatalf("record %d: salt is not the PRF value", i)
		}
	}
	l := w.lot([]Input{{Nf: w.p.Nf(hA), Q: 60, Gamma: 0}}, 60, []int64{1, 2})
	c2, _, _, err := w.st.Batch([]*Record{l})
	if err != nil {
		t.Fatal(err)
	}
	var wb big.Int
	want := SaltPRF(k, 3)
	want.BigInt(&wb)
	if got := c2.S[0].Zeta.(*big.Int); got.Cmp(&wb) == 0 {
		t.Fatal("trader record got the cooperative's PRF salt")
	}
}
